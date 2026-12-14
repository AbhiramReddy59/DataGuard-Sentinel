import type {
  Scenario,
  SecurityIncident,
  ServiceTelemetry,
  ThreatState,
  PayloadDiffState,
} from "../types/sentinel";

const API_BASE_URL =
  import.meta.env.VITE_API_BASE_URL ?? "http://localhost:8000/api/v1";

interface ApiOverview {
  services?: Array<{
    service_id: string;
    status?: string;
    average_latency_ms?: number;
    requests_per_min?: number;
    rows_returned?: number;
    pii_fields_detected?: number;
    blocked_requests?: number;
    sparkline?: number[];
  }>;
  aggregate_qps?: number;
  average_latency_ms?: number;
  median_latency_ms?: number;
  total_queries_inspected?: number;
  blocked_probe_count?: number;
  blocked_pii_field_count?: number;
}

interface ApiIncident {
  incident_id: string;
  detected_at: string;
  service_id: string;
  gate_triggered: string;
  severity: "WARNING" | "CRITICAL";
  rule_code: string;
  summary: string;
  metadata_json?: Record<string, unknown>;
}

const SERVICES = [
  { backendId: "loyalty_api_svc", id: "loyalty_service" },
  { backendId: "warehouse_sync_svc", id: "warehouse_sync" },
  { backendId: "analytics_bi_svc", id: "analytics_readonly" },
  { backendId: "support_portal_svc", id: "support_portal" },
] as const;

const threatFromRule = (rule: string): ThreatState => {
  if (rule.includes("PII")) return "PII_SCHEMA_VIOLATION";
  if (rule.includes("CROSS_DOMAIN") || rule.includes("BOUNDARY")) {
    return "BLAST_RADIUS_VIOLATION";
  }
  if (rule.includes("VOLUME") || rule.includes("SCRAPE")) {
    return "BULK_SCRAPE_BURST";
  }
  if (rule.includes("DRIFT")) return "BEHAVIORAL_DRIFT";
  return "NOMINAL";
};

const fieldsFromIncident = (incident: ApiIncident): string[] => {
  const metadata = incident.metadata_json;
  if (!metadata) return [];
  const fields = metadata.redacted_fields;
  return Array.isArray(fields) && fields.every((field) => typeof field === "string")
    ? fields
    : [];
};

export function normalizeServices(overview: ApiOverview): ServiceTelemetry[] {
  const services = new Map(
    (overview.services ?? []).map((service) => [service.service_id, service]),
  );
  return SERVICES.map(({ backendId, id }, index) => {
    const service = services.get(backendId);
    const rpm = service?.requests_per_min ?? 0;
    const latency = service?.average_latency_ms ?? overview.average_latency_ms ?? 0;
    const risk = Math.min(
      1,
      Math.max(0, service?.sparkline?.[0] ?? (service?.blocked_requests ? 0.9 : 0.04)),
    );
    const gateStatus =
      service?.blocked_requests && service.blocked_requests > 0
        ? "BLOCKED"
        : service?.pii_fields_detected && service.pii_fields_detected > 0
          ? "MASKED"
          : "NOMINAL";
    return {
      id,
      backendId,
      requestsPerMinute: rpm,
      rowsReturned: Math.round(
        service?.rows_returned ?? rpm * [7, 18, 30, 2][index],
      ),
      riskScore: risk,
      gateStatus,
      latencyMs: latency,
      sparkline: service?.sparkline ?? [],
    };
  });
}

export async function fetchOverview(signal?: AbortSignal): Promise<ApiOverview> {
  const response = await fetch(`${API_BASE_URL}/telemetry/overview`, { signal });
  if (!response.ok) throw new Error(`Telemetry request failed (${response.status})`);
  return (await response.json()) as ApiOverview;
}

export async function fetchIncidents(signal?: AbortSignal): Promise<SecurityIncident[]> {
  const response = await fetch(`${API_BASE_URL}/incidents?limit=50`, { signal });
  if (!response.ok) throw new Error(`Incident request failed (${response.status})`);
  const result = (await response.json()) as { items?: ApiIncident[] };
  return (result.items ?? []).map((incident) => ({
    incidentId: incident.incident_id,
    timestamp: incident.detected_at,
    serviceId: SERVICES.find(({ backendId }) => backendId === incident.service_id)?.id
      ?? incident.service_id,
    gate: incident.gate_triggered,
    severity: incident.severity,
    threat: threatFromRule(incident.rule_code),
    redactedFields: fieldsFromIncident(incident),
    summary: incident.summary,
  }));
}

export async function triggerScenario(
  scenario: Scenario | "RESET_NORMAL",
): Promise<{ payload_diff?: PayloadDiffState | null }> {
  const response = await fetch(`${API_BASE_URL}/simulate/${scenario}`, {
    method: "POST",
  });
  if (!response.ok) throw new Error(`Simulation request failed (${response.status})`);
  return (await response.json()) as { payload_diff?: PayloadDiffState | null };
}

export async function exportIncidentsCsv(
  incidents: SecurityIncident[],
): Promise<void> {
  const escape = (value: string) => `"${value.replaceAll('"', '""')}"`;
  const rows = [
    ["Timestamp", "Service ID", "Gate", "Severity", "Threat", "Redacted fields", "Summary"],
    ...incidents.map((incident) => [
      incident.timestamp,
      incident.serviceId,
      incident.gate,
      incident.severity,
      incident.threat,
      incident.redactedFields.join("; "),
      incident.summary,
    ]),
  ];
  const csv = rows.map((row) => row.map(escape).join(",")).join("\r\n");
  const url = URL.createObjectURL(new Blob([csv], { type: "text/csv;charset=utf-8" }));
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = `dataguard-compliance-${new Date().toISOString().slice(0, 10)}.csv`;
  anchor.click();
  URL.revokeObjectURL(url);
}
