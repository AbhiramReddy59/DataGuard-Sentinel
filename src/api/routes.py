from datetime import datetime, timezone
import csv
import io
import time
from uuid import uuid4

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import StreamingResponse

from src.sentinel.policy_engine import enforce_policy
from src.sentinel.pii_scanner import scan_and_redact
from src.sentinel.schemas import GateResult, IncidentSeverity, InspectionVerdict, QueryInspectionRequest


router = APIRouter(prefix="/api/v1")


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def redacted_fields_for(incident: dict) -> list[str]:
    if incident.get("gate_triggered") != "GATE_2":
        return []

    fields = incident.get("redacted_fields") or []
    summary_prefix = "Detected and handled PII fields: "
    if not fields and incident.get("summary", "").startswith(summary_prefix):
        fields = incident["summary"][len(summary_prefix):].split(", ")
    if not fields:
        metadata = incident.get("metadata_json", {})
        if isinstance(metadata, dict):
            fields = metadata.get("redacted_fields", [])
    return list(dict.fromkeys(str(field).upper() for field in fields if field))


def threat_type_for(incident: dict) -> str:
    gate = incident.get("gate_triggered")
    if gate == "GATE_1":
        return "BLAST_RADIUS_VIOLATION"
    if gate == "GATE_2":
        return "PII_SCHEMA_VIOLATION"
    if gate == "GATE_3":
        return (
            "BEHAVIORAL_DRIFT"
            if incident.get("rule_code") == "ROLLING_DRIFT"
            else "BEHAVIORAL_ANOMALY"
        )
    return incident.get("threat_type", "NOMINAL")


@router.post("/proxy/query", response_model=InspectionVerdict)
async def proxy_query(payload: QueryInspectionRequest, request: Request):
    started = time.perf_counter()
    gates: list[GateResult] = []

    allowed, rule_code, detail = enforce_policy(
        payload.service_id.value,
        payload.target_domain,
        payload.row_count,
    )
    if not allowed:
        elapsed = (time.perf_counter() - started) * 1000
        gates.append(GateResult(
            gate="POLICY",
            rule_code=rule_code or "POLICY_BLOCK",
            severity=IncidentSeverity.critical,
            triggered=True,
            summary=detail or "Cross-domain access denied",
        ))
        incident = {
            "incident_id": uuid4(),
            "service_id": payload.service_id.value,
            "gate_triggered": "GATE_1",
            "severity": "CRITICAL",
            "threat_type": "BLAST_RADIUS_VIOLATION",
            "rule_code": rule_code,
            "summary": detail,
            "redacted_fields": [],
            "metadata_json": {
                "target_domain": payload.target_domain,
                "row_count": payload.row_count,
            },
        }
        await request.app.state.repository.insert_incident(incident)
        request.app.state.incidents.insert(0, {
            **incident,
            "detected_at": utc_now_iso(),
        })
        raise HTTPException(
            status_code=403,
            detail={
                "type": "https://dataguard.local/problems/cross-domain",
                "title": "Forbidden",
                "status": 403,
                "detail": detail,
                "instance": request.url.path,
            },
        )

    if rule_code:
        gates.append(GateResult(
            gate="POLICY",
            rule_code=rule_code,
            severity=IncidentSeverity.warning,
            triggered=True,
            summary=detail or "Policy warning",
        ))

    sanitized, redacted, findings = scan_and_redact(payload.sample_payload)
    if findings:
        redacted_fields = list(dict.fromkeys(findings))
        summary = f"Detected and handled PII fields: {', '.join(redacted_fields)}"
        gates.append(GateResult(
            gate="PII",
            rule_code="PII_SCHEMA_EXPOSURE",
            severity=IncidentSeverity.warning,
            triggered=True,
            summary=summary,
        ))
        incident = {
            "incident_id": uuid4(),
            "service_id": payload.service_id.value,
            "gate_triggered": "GATE_2",
            "severity": "WARNING",
            "threat_type": "PII_SCHEMA_VIOLATION",
            "rule_code": "PII_SCHEMA_EXPOSURE",
            "summary": summary,
            "redacted_fields": redacted_fields,
            "metadata_json": {
                "redacted_fields": redacted_fields,
                "target_domain": payload.target_domain,
            },
        }
        await request.app.state.repository.insert_incident(incident)
        request.app.state.incidents.insert(0, {
            **incident,
            "detected_at": utc_now_iso(),
        })

    hour = datetime.now(timezone.utc).hour
    off_hours = hour < 7 or hour >= 20
    anomaly = request.app.state.anomaly_engine.score(
        payload.service_id.value,
        payload.row_count,
        payload.requests_per_min,
        payload.pagination_offset,
        payload.unique_ids_queried,
        off_hours,
    )
    if anomaly.triggered:
        gates.append(GateResult(
            gate="ANOMALY",
            rule_code=anomaly.rule_code or "ANOMALY",
            severity=IncidentSeverity(anomaly.severity),
            triggered=True,
            summary=anomaly.summary,
        ))
        incident = {
            "incident_id": uuid4(),
            "service_id": payload.service_id.value,
            "gate_triggered": "GATE_3",
            "severity": anomaly.severity,
            "threat_type": anomaly.threat_type,
            "rule_code": anomaly.rule_code,
            "summary": anomaly.summary,
            "redacted_fields": [],
            "metadata_json": {
                "rows": payload.row_count,
                "requests_per_min": payload.requests_per_min,
                "pagination_offset": payload.pagination_offset,
                "unique_ids": payload.unique_ids_queried,
            },
        }
        await request.app.state.repository.insert_incident(incident)
        request.app.state.incidents.insert(0, {
            **incident,
            "detected_at": utc_now_iso(),
        })

    elapsed = (time.perf_counter() - started) * 1000
    verdict_status = "BLOCKED" if any(g.severity == IncidentSeverity.critical for g in gates) else (
        "WARNING" if any(g.triggered for g in gates) else "ALLOWED"
    )
    telemetry = {
        "service_id": payload.service_id.value,
        "target_domain": payload.target_domain,
        "rows_returned": payload.row_count,
        "requests_per_min": payload.requests_per_min,
        "pagination_depth": payload.pagination_offset,
        "unique_ids_queried": payload.unique_ids_queried,
        "pii_fields_detected": len(findings),
        "anomaly_score": anomaly.score,
        "status": verdict_status,
        "latency_ms": elapsed,
    }
    await request.app.state.repository.insert_telemetry(telemetry)

    return InspectionVerdict(
        allowed=verdict_status != "BLOCKED",
        status=verdict_status,
        latency_ms=elapsed,
        pii_fields_detected=len(findings),
        pii_redacted=redacted,
        sanitized_payload=sanitized,
        anomaly_score=anomaly.score,
        gates=gates,
    )


@router.get("/telemetry/overview")
async def telemetry_overview(request: Request):
    overview = await request.app.state.repository.overview()
    sparkline_records = overview.get("sparkline", [])
    if sparkline_records and isinstance(sparkline_records[0], dict):
        overview["sparkline"] = [float(r["anomaly_score"]) for r in sparkline_records]
    return overview


@router.get("/incidents")
async def incidents(
    request: Request,
    severity: IncidentSeverity | None = None,
    limit: int = 100,
    offset: int = 0,
    format: str = "json",
):
    rows = await request.app.state.repository.incidents(
        severity.value if severity else None,
        limit,
        offset,
    )
    if not rows:
        rows = request.app.state.incidents
        if severity:
            rows = [row for row in rows if row["severity"] == severity.value]

    rows = [dict(row) for row in rows]
    for row in rows:
        row["redacted_fields"] = redacted_fields_for(row)
        row["threat_type"] = threat_type_for(row)

    if format.lower() == "csv":
        stream = io.StringIO()
        fieldnames = [
            "incident_id", "detected_at", "service_id", "gate_triggered",
            "severity", "threat_type", "rule_code", "redacted_fields", "summary",
        ]
        writer = csv.DictWriter(stream, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(
            {
                **row,
                "redacted_fields": ", ".join(row["redacted_fields"]) or "None",
            }
            for row in rows
        )
        stream.seek(0)
        return StreamingResponse(
            iter([stream.read()]),
            media_type="text/csv",
            headers={"Content-Disposition": 'attachment; filename="dataguard-incidents.csv"'},
        )
    return {"items": rows, "limit": limit, "offset": offset}


@router.post("/simulate/{scenario}")
async def simulate(scenario: str, request: Request):
    valid = {
        "PII_SCHEMA_LEAK",
        "BULK_SCRAPE_BURST",
        "LOW_AND_SLOW_EXFIL",
        "LATERAL_BOUNDARY_PROBE",
        "RESET_NORMAL",
    }
    if scenario not in valid:
        raise HTTPException(status_code=404, detail=f"Unknown scenario: {scenario}")
    request.app.state.simulation_scenario = scenario
    if scenario == "RESET_NORMAL":
        request.app.state.anomaly_engine.reset_baselines()
        return {"scenario": scenario, "active": True, "triggered_at": utc_now_iso()}

    def make_query(service_id, target_domain, row_count, requests_per_min, sample_payload=None):
        return QueryInspectionRequest(
            service_id=service_id,
            target_domain=target_domain,
            row_count=row_count,
            pagination_offset=100,
            requests_per_min=requests_per_min,
            unique_ids_queried=50,
            sample_payload=sample_payload or {},
        )

    result = None
    status_code = 200
    payload_diff = None
    if scenario == "PII_SCHEMA_LEAK":
        payload = {"dob": "1994-08-19", "address": "42 Wallaby Way"}
        result = await proxy_query(
            make_query(
                "loyalty_api_svc",
                "loyalty_points",
                100,
                20,
                payload,
            ),
            request,
        )
        payload_diff = {
            "upstream": payload,
            "governed": result.sanitized_payload,
        }
    elif scenario == "LATERAL_BOUNDARY_PROBE":
        try:
            await proxy_query(
                make_query("loyalty_api_svc", "identity_vault", 10, 20),
                request,
            )
        except HTTPException as exc:
            status_code = exc.status_code
            result = {"problem": exc.detail}
    elif scenario == "BULK_SCRAPE_BURST":
        result = await proxy_query(
            make_query("analytics_bi_svc", "aggregated_metrics", 20_000, 180),
            request,
        )
    else:
        service_id = "warehouse_sync_svc"
        domain = "inventory_stock"
        engine = request.app.state.anomaly_engine
        hour = datetime.now(timezone.utc).hour
        off_hours = hour < 7 or hour >= 20
        if not engine.has_reference(service_id, off_hours):
            for index in range(12):
                result = await proxy_query(
                    make_query(
                        service_id,
                        domain,
                        200 + index % 3,
                        20 + index % 3,
                    ),
                    request,
                )

        for requests_per_min in range(25, 201, 5):
            result = await proxy_query(
                make_query(service_id, domain, 200, requests_per_min),
                request,
            )
            if any(
                gate.rule_code == "ROLLING_DRIFT"
                for gate in result.gates
            ):
                break
        else:
            raise HTTPException(
                status_code=500,
                detail="Low-and-slow exercise did not cross the rolling drift threshold",
            )

    if hasattr(result, "model_dump"):
        result = result.model_dump(mode="json")
    return {
        "scenario": scenario,
        "active": True,
        "triggered_at": utc_now_iso(),
        "status_code": status_code,
        "result": result,
        "payload_diff": payload_diff,
    }
