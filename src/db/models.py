SCHEMA_SQL = """
CREATE EXTENSION IF NOT EXISTS timescaledb;

CREATE TABLE IF NOT EXISTS query_telemetry (
    recorded_at TIMESTAMPTZ NOT NULL,
    service_id VARCHAR(64) NOT NULL,
    target_domain VARCHAR(64) NOT NULL,
    rows_returned INTEGER NOT NULL,
    requests_per_min DOUBLE PRECISION NOT NULL,
    pagination_depth INTEGER NOT NULL,
    unique_ids_queried INTEGER NOT NULL,
    pii_fields_detected INTEGER NOT NULL DEFAULT 0,
    anomaly_score DOUBLE PRECISION NOT NULL,
    status VARCHAR(24) NOT NULL,
    latency_ms DOUBLE PRECISION NOT NULL
);

SELECT create_hypertable('query_telemetry', 'recorded_at', if_not_exists => TRUE);

CREATE TABLE IF NOT EXISTS security_incidents (
    incident_id UUID PRIMARY KEY,
    detected_at TIMESTAMPTZ NOT NULL,
    service_id VARCHAR(64) NOT NULL,
    gate_triggered VARCHAR(32) NOT NULL,
    severity VARCHAR(16) NOT NULL,
    rule_code VARCHAR(64) NOT NULL,
    summary TEXT NOT NULL,
    metadata_json JSONB NOT NULL
);
"""
