export type ServiceState = "NOMINAL" | "MASKED" | "BLOCKED";
export type ThreatState =
  | "NOMINAL"
  | "BEHAVIORAL_ANOMALY"
  | "BEHAVIORAL_DRIFT"
  | "PII_SCHEMA_VIOLATION"
  | "BLAST_RADIUS_VIOLATION"
  | "BULK_SCRAPE_BURST";

export type Scenario =
  | "PII_SCHEMA_LEAK"
  | "LATERAL_BOUNDARY_PROBE"
  | "BULK_SCRAPE_BURST"
  | "LOW_AND_SLOW_EXFIL";

export type CameraPreset = "Overview" | "Gate Inspection" | "Database Core";

export interface ServiceTelemetry {
  id: string;
  backendId: string;
  requestsPerMinute: number;
  rowsReturned: number;
  riskScore: number;
  gateStatus: ServiceState;
  latencyMs: number;
  sparkline: number[];
}

export interface SecurityIncident {
  incidentId: string;
  timestamp: string;
  serviceId: string;
  gate: string;
  severity: "WARNING" | "CRITICAL";
  threat: ThreatState;
  redactedFields: string[];
  summary: string;
}

export interface SentinelMetrics {
  totalQueries: number;
  piiMasked: number;
  blockedProbes: number;
  medianLatencyMs: number;
}

export interface PayloadDiffState {
  upstream: Record<string, unknown>;
  governed: Record<string, unknown>;
}

export interface SentinelTelemetry {
  services: ServiceTelemetry[];
  incidents: SecurityIncident[];
  metrics: SentinelMetrics;
  threat: ThreatState;
  connection: "LIVE" | "DEMO" | "OFFLINE";
  activeScenario: Scenario | null;
  payloadDiff: PayloadDiffState | null;
}
