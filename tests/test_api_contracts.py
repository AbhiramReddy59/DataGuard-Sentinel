from fastapi.testclient import TestClient
import csv
import io

from src.api.main import app


def test_health_endpoint_reports_degraded_without_database():
    with TestClient(app) as client:
        response = client.get("/health")
    assert response.status_code in (200, 503)
    assert "isolation_forest" in response.json()


def test_strict_schema_rejects_extra_fields():
    with TestClient(app) as client:
        response = client.post("/api/v1/proxy/query", json={
            "service_id": "loyalty_api_svc",
            "target_domain": "loyalty_points",
            "row_count": 10,
            "pagination_offset": 0,
            "unexpected": True,
        })
    assert response.status_code == 422
    assert response.headers["content-type"].startswith("application/problem+json")


def test_nominal_query_contract():
    with TestClient(app) as client:
        response = client.post("/api/v1/proxy/query", json={
            "service_id": "loyalty_api_svc",
            "target_domain": "loyalty_points",
            "row_count": 100,
            "pagination_offset": 10,
            "requests_per_min": 20,
            "unique_ids_queried": 40,
            "sample_payload": {"customer": "ok"},
        })
    assert response.status_code == 200
    body = response.json()
    assert body["allowed"] is True
    assert "latency_ms" in body
    assert body["status"] in {"ALLOWED", "WARNING"}


def test_overview_and_incidents_contracts():
    with TestClient(app) as client:
        overview = client.get("/api/v1/telemetry/overview")
        incidents = client.get("/api/v1/incidents")
        csv_response = client.get("/api/v1/incidents?format=csv")
        simulation = client.post("/api/v1/simulate/RESET_NORMAL")
    assert overview.status_code == 200
    assert incidents.status_code == 200
    assert csv_response.status_code == 200
    assert csv_response.headers["content-type"].startswith("text/csv")
    assert simulation.status_code == 200


def test_pii_simulation_returns_sanitized_payload_and_audit_event():
    with TestClient(app) as client:
        response = client.post("/api/v1/simulate/PII_SCHEMA_LEAK")
        incidents = client.get("/api/v1/incidents").json()["items"]
        csv_response = client.get("/api/v1/incidents?format=csv")

    assert response.status_code == 200
    result = response.json()["result"]
    assert result["sanitized_payload"] == {
        "dob": "[REDACTED_DOB]",
        "address": None,
    }
    gate_two_incidents = [
        incident for incident in incidents
        if incident["gate_triggered"] == "GATE_2"
    ]
    pii_incident = next(
        incident for incident in gate_two_incidents
        if incident["redacted_fields"] == ["DOB", "ADDRESS"]
    )
    assert pii_incident["metadata_json"]["redacted_fields"] == ["DOB", "ADDRESS"]
    assert pii_incident["threat_type"] == "PII_SCHEMA_VIOLATION"
    csv_incidents = list(csv.DictReader(io.StringIO(csv_response.text)))
    assert any(
        (
            incident["redacted_fields"],
            incident["threat_type"],
        ) == ("DOB, ADDRESS", "PII_SCHEMA_VIOLATION")
        for incident in csv_incidents
    )


def test_lateral_simulation_returns_problem_details_and_gate_one_audit():
    with TestClient(app) as client:
        response = client.post("/api/v1/simulate/LATERAL_BOUNDARY_PROBE")
        incidents = client.get("/api/v1/incidents").json()["items"]

    body = response.json()
    assert body["status_code"] == 403
    assert body["result"]["problem"]["status"] == 403
    gate_one_incidents = [
        incident for incident in incidents
        if incident["gate_triggered"] == "GATE_1"
    ]
    cross_domain_incidents = [
        incident for incident in gate_one_incidents
        if incident["rule_code"] == "CROSS_DOMAIN_FORBIDDEN"
    ]
    assert cross_domain_incidents
    assert all(
        incident["threat_type"] == "BLAST_RADIUS_VIOLATION"
        for incident in cross_domain_incidents
    )
    assert all(
        incident["redacted_fields"] == []
        for incident in cross_domain_incidents
    )


def test_bulk_scrape_simulation_crosses_volume_gate():
    with TestClient(app) as client:
        response = client.post("/api/v1/simulate/BULK_SCRAPE_BURST")
        incidents = client.get("/api/v1/incidents").json()["items"]
        csv_response = client.get("/api/v1/incidents?format=csv")

    result = response.json()["result"]
    assert result["status"] == "BLOCKED"
    assert any(gate["rule_code"] == "VOLUME_CEILING" for gate in result["gates"])
    gate_three_incidents = [
        incident for incident in incidents
        if (
            incident["gate_triggered"],
            incident["rule_code"],
        ) == ("GATE_3", "VOLUME_CEILING")
    ]
    assert gate_three_incidents
    assert all(
        incident["threat_type"] == "BEHAVIORAL_ANOMALY"
        for incident in gate_three_incidents
    )
    csv_incidents = list(csv.DictReader(io.StringIO(csv_response.text)))
    assert any(
        (
            incident["rule_code"],
            incident["threat_type"],
        ) == ("VOLUME_CEILING", "BEHAVIORAL_ANOMALY")
        for incident in csv_incidents
    )


def test_low_and_slow_simulation_crosses_rolling_drift_gate():
    with TestClient(app) as client:
        response = client.post("/api/v1/simulate/LOW_AND_SLOW_EXFIL")
        incidents = client.get("/api/v1/incidents").json()["items"]

    result = response.json()["result"]
    assert any(gate["rule_code"] == "ROLLING_DRIFT" for gate in result["gates"])
    gate_three_incidents = [
        incident for incident in incidents
        if incident["gate_triggered"] == "GATE_3"
    ]
    assert gate_three_incidents
    assert all(incident["redacted_fields"] == [] for incident in gate_three_incidents)
    assert all(
        incident["threat_type"] == "BEHAVIORAL_DRIFT"
        for incident in gate_three_incidents
        if incident["rule_code"] == "ROLLING_DRIFT"
    )


def test_frontend_origin_is_allowed_for_api_polling():
    with TestClient(app) as client:
        response = client.options(
            "/api/v1/telemetry/overview",
            headers={
                "Origin": "http://localhost:5173",
                "Access-Control-Request-Method": "GET",
            },
        )
    assert response.status_code == 200
    assert response.headers["access-control-allow-origin"] == "http://localhost:5173"
