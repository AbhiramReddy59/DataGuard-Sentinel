from enum import Enum
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class ServiceId(str, Enum):
    loyalty_api_svc = "loyalty_api_svc"
    warehouse_sync_svc = "warehouse_sync_svc"
    analytics_bi_svc = "analytics_bi_svc"
    support_portal_svc = "support_portal_svc"


class IncidentSeverity(str, Enum):
    nominal = "NOMINAL"
    warning = "WARNING"
    critical = "CRITICAL"


class QueryInspectionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    service_id: ServiceId
    target_domain: str = Field(min_length=1, max_length=64)
    row_count: int = Field(ge=0, le=100_000)
    pagination_offset: int = Field(ge=0, le=1_000_000)
    sample_payload: dict[str, Any] = Field(default_factory=dict)
    requests_per_min: float = Field(default=1.0, ge=0)
    unique_ids_queried: int = Field(default=1, ge=0)


class GateResult(BaseModel):
    gate: str
    rule_code: str
    severity: IncidentSeverity
    triggered: bool
    summary: str


class InspectionVerdict(BaseModel):
    allowed: bool
    status: str
    latency_ms: float
    pii_fields_detected: int
    pii_redacted: dict[str, str]
    sanitized_payload: dict[str, Any]
    anomaly_score: float
    gates: list[GateResult]


class QueryTelemetry(BaseModel):
    recorded_at: str
    service_id: str
    target_domain: str
    rows_returned: int
    requests_per_min: float
    pagination_depth: int
    unique_ids_queried: int
    pii_fields_detected: int
    anomaly_score: float
    status: str
    latency_ms: float


class Incident(BaseModel):
    incident_id: UUID
    detected_at: str
    service_id: str
    gate_triggered: str
    severity: IncidentSeverity
    threat_type: str
    rule_code: str
    summary: str
    metadata_json: dict[str, Any]
