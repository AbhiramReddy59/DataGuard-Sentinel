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
    threat_type VARCHAR(32) NOT NULL DEFAULT 'NOMINAL',
    rule_code VARCHAR(64) NOT NULL,
    summary TEXT NOT NULL,
    redacted_fields JSONB NOT NULL DEFAULT '[]'::jsonb,
    metadata_json JSONB NOT NULL
);

ALTER TABLE security_incidents
    ADD COLUMN IF NOT EXISTS redacted_fields JSONB NOT NULL DEFAULT '[]'::jsonb;

ALTER TABLE security_incidents
    ADD COLUMN IF NOT EXISTS threat_type VARCHAR(32) NOT NULL DEFAULT 'NOMINAL';

UPDATE security_incidents
SET redacted_fields = to_jsonb(string_to_array(split_part(summary, ': ', 2), ', '))
WHERE gate_triggered = 'GATE_2'
  AND redacted_fields = '[]'::jsonb
  AND summary LIKE 'Detected and handled PII fields: %';

UPDATE security_incidents
SET threat_type = CASE
    WHEN gate_triggered = 'GATE_1' THEN 'BLAST_RADIUS_VIOLATION'
    WHEN gate_triggered = 'GATE_2' THEN 'PII_SCHEMA_VIOLATION'
    WHEN gate_triggered = 'GATE_3' AND rule_code = 'ROLLING_DRIFT'
        THEN 'BEHAVIORAL_DRIFT'
    WHEN gate_triggered = 'GATE_3' THEN 'BEHAVIORAL_ANOMALY'
    ELSE threat_type
END
WHERE threat_type = 'NOMINAL'
  AND gate_triggered IN ('GATE_1', 'GATE_2', 'GATE_3');
"""
