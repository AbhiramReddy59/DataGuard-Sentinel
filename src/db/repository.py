import json
from datetime import datetime, timezone

import asyncpg


class Repository:
    def __init__(self, pool: asyncpg.Pool | None) -> None:
        self.pool = pool

    async def ping(self) -> bool:
        if self.pool is None:
            return False
        async with self.pool.acquire() as connection:
            await connection.fetchval("SELECT 1")
        return True

    async def insert_telemetry(self, data: dict) -> None:
        if self.pool is None:
            return
        async with self.pool.acquire() as connection:
            await connection.execute(
                """
                INSERT INTO query_telemetry (
                    recorded_at, service_id, target_domain, rows_returned,
                    requests_per_min, pagination_depth, unique_ids_queried,
                    pii_fields_detected, anomaly_score, status, latency_ms
                ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
                """,
                datetime.now(timezone.utc),
                data["service_id"],
                data["target_domain"],
                data["rows_returned"],
                data["requests_per_min"],
                data["pagination_depth"],
                data["unique_ids_queried"],
                data["pii_fields_detected"],
                data["anomaly_score"],
                data["status"],
                data["latency_ms"],
            )

    async def insert_incident(self, incident: dict) -> None:
        if self.pool is None:
            return
        async with self.pool.acquire() as connection:
            await connection.execute(
                """
                INSERT INTO security_incidents (
                    incident_id, detected_at, service_id, gate_triggered,
                    severity, threat_type, rule_code, summary,
                    redacted_fields, metadata_json
                ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
                """,
                incident["incident_id"],
                datetime.now(timezone.utc),
                incident["service_id"],
                incident["gate_triggered"],
                incident["severity"],
                incident["threat_type"],
                incident["rule_code"],
                incident["summary"],
                json.dumps(incident["redacted_fields"]),
                json.dumps(incident["metadata_json"]),
            )

    async def overview(self) -> dict:
        if self.pool is None:
            return {
                "services": [],
                "aggregate_qps": 0.0,
                "total_queries_inspected": 0,
                "blocked_probe_count": 0,
                "median_latency_ms": 0.0,
                "blocked_pii_field_count": 0,
                "average_latency_ms": 0.0,
                "sparkline": [],
            }
        async with self.pool.acquire() as connection:
            rows = await connection.fetch(
                """
                SELECT service_id, COUNT(*) AS samples,
                       AVG(requests_per_min) AS rpm,
                       AVG(rows_returned) AS rows_returned,
                       AVG(latency_ms) AS latency,
                       SUM(pii_fields_detected) AS pii,
                       COUNT(*) FILTER (WHERE status = 'BLOCKED') AS blocked,
                       array_agg(anomaly_score ORDER BY recorded_at DESC) FILTER (
                           WHERE recorded_at >= NOW() - INTERVAL '30 minutes'
                       ) AS scores
                FROM query_telemetry
                WHERE recorded_at >= NOW() - INTERVAL '30 minutes'
                GROUP BY service_id
                """
            )
            return {
                "services": [
                    {
                        "service_id": r["service_id"],
                        "samples": r["samples"],
                        "requests_per_min": float(r["rpm"] or 0),
                        "rows_returned": float(r["rows_returned"] or 0),
                        "average_latency_ms": float(r["latency"] or 0),
                        "pii_fields_detected": int(r["pii"] or 0),
                        "blocked_requests": r["blocked"],
                        "status": "WARNING" if r["blocked"] else "NOMINAL",
                        "sparkline": [float(v) for v in (r["scores"] or [])][:30],
                    }
                    for r in rows
                ],
                "aggregate_qps": await connection.fetchval(
                    "SELECT COALESCE(SUM(requests_per_min),0)/60 FROM query_telemetry "
                    "WHERE recorded_at >= NOW() - INTERVAL '30 minutes'"
                ),
                "total_queries_inspected": await connection.fetchval(
                    "SELECT COUNT(*) FROM query_telemetry "
                    "WHERE recorded_at >= NOW() - INTERVAL '30 minutes'"
                ),
                "blocked_probe_count": await connection.fetchval(
                    "SELECT COUNT(*) FROM security_incidents "
                    "WHERE gate_triggered='GATE_1' "
                    "AND detected_at >= NOW() - INTERVAL '30 minutes'"
                ),
                "median_latency_ms": await connection.fetchval(
                    "SELECT COALESCE(percentile_cont(0.5) WITHIN GROUP "
                    "(ORDER BY latency_ms),0) FROM query_telemetry "
                    "WHERE recorded_at >= NOW() - INTERVAL '30 minutes'"
                ),
                "blocked_pii_field_count": await connection.fetchval(
                    "SELECT COALESCE(SUM(pii_fields_detected),0) FROM query_telemetry "
                    "WHERE recorded_at >= NOW() - INTERVAL '30 minutes'"
                ),
                "average_latency_ms": await connection.fetchval(
                    "SELECT COALESCE(AVG(latency_ms),0) FROM query_telemetry "
                    "WHERE recorded_at >= NOW() - INTERVAL '30 minutes'"
                ),
                "sparkline": await connection.fetch(
                    "SELECT anomaly_score FROM query_telemetry "
                    "WHERE recorded_at >= NOW() - INTERVAL '30 minutes' "
                    "ORDER BY recorded_at DESC LIMIT 30"
                ),
            }

    async def incidents(self, severity: str | None = None, limit: int = 100, offset: int = 0) -> list[dict]:
        if self.pool is None:
            return []
        async with self.pool.acquire() as connection:
            if severity:
                rows = await connection.fetch(
                    "SELECT * FROM security_incidents WHERE severity=$1 "
                    "ORDER BY detected_at DESC LIMIT $2 OFFSET $3",
                    severity,
                    limit,
                    offset,
                )
            else:
                rows = await connection.fetch(
                    "SELECT * FROM security_incidents "
                    "ORDER BY detected_at DESC LIMIT $1 OFFSET $2",
                    limit,
                    offset,
                )
            incidents = []
            for row in rows:
                incident = dict(row)
                for field in ("metadata_json", "redacted_fields"):
                    if isinstance(incident[field], str):
                        incident[field] = json.loads(incident[field])
                incidents.append(incident)
            return incidents
