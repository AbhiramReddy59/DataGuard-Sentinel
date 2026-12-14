import { useCallback, useEffect, useRef, useState } from "react";
import {
  fetchIncidents,
  fetchOverview,
  normalizeServices,
  triggerScenario as requestScenario,
} from "../api/client";
import type {
  Scenario,
  SecurityIncident,
  SentinelTelemetry,
  ServiceTelemetry,
  ThreatState,
} from "../types/sentinel";

const DEMO_SERVICES: ServiceTelemetry[] = [
  {
    id: "loyalty_service",
    backendId: "loyalty_api_svc",
    requestsPerMinute: 184,
    rowsReturned: 438,
    riskScore: 0.08,
    gateStatus: "NOMINAL",
    latencyMs: 21.4,
    sparkline: [0.08, 0.1, 0.07, 0.11, 0.08, 0.09, 0.12, 0.08],
  },
  {
    id: "warehouse_sync",
    backendId: "warehouse_sync_svc",
    requestsPerMinute: 72,
    rowsReturned: 826,
    riskScore: 0.12,
    gateStatus: "NOMINAL",
    latencyMs: 28.1,
    sparkline: [0.1, 0.09, 0.12, 0.1, 0.11, 0.12, 0.08, 0.12],
  },
  {
    id: "analytics_readonly",
    backendId: "analytics_bi_svc",
    requestsPerMinute: 36,
    rowsReturned: 1240,
    riskScore: 0.04,
    gateStatus: "NOMINAL",
    latencyMs: 16.8,
    sparkline: [0.04, 0.05, 0.04, 0.07, 0.06, 0.04, 0.05, 0.04],
  },
  {
    id: "support_portal",
    backendId: "support_portal_svc",
    requestsPerMinute: 28,
    rowsReturned: 42,
    riskScore: 0.06,
    gateStatus: "NOMINAL",
    latencyMs: 19.2,
    sparkline: [0.06, 0.07, 0.05, 0.06, 0.08, 0.06, 0.05, 0.06],
  },
];

const DEFAULT_METRICS = {
  totalQueries: 284_190,
  piiMasked: 1_284,
  blockedProbes: 37,
  medianLatencyMs: 21.4,
};

const SCENARIO_DETAILS: Record<
  Scenario,
  { threat: ThreatState; gate: string; severity: "WARNING" | "CRITICAL"; fields: string[]; summary: string }
> = {
  PII_SCHEMA_LEAK: {
    threat: "PII_SCHEMA_VIOLATION",
    gate: "GATE_2",
    severity: "WARNING",
    fields: ["date_of_birth", "residential_address"],
    summary: "Restricted identity attributes were intercepted and redacted at the minimisation gate.",
  },
  LATERAL_BOUNDARY_PROBE: {
    threat: "BLAST_RADIUS_VIOLATION",
    gate: "GATE_1",
    severity: "CRITICAL",
    fields: [],
    summary: "Cross-domain table access denied by service-account isolation policy.",
  },
  BULK_SCRAPE_BURST: {
    threat: "BULK_SCRAPE_BURST",
    gate: "GATE_3",
    severity: "CRITICAL",
    fields: [],
    summary: "Abrupt row-volume and pagination spike exceeds the calibrated query envelope.",
  },
  LOW_AND_SLOW_EXFIL: {
    threat: "BEHAVIORAL_DRIFT",
    gate: "GATE_3",
    severity: "WARNING",
    fields: [],
    summary: "Gradual request-rate drift crossed the per-service rolling 8-sigma baseline.",
  },
};

const scenarioService: Record<Scenario, string> = {
  PII_SCHEMA_LEAK: "loyalty_service",
  LATERAL_BOUNDARY_PROBE: "loyalty_service",
  BULK_SCRAPE_BURST: "analytics_readonly",
  LOW_AND_SLOW_EXFIL: "warehouse_sync",
};

function median(values: number[]): number {
  if (values.length === 0) return 0;
  const ordered = [...values].sort((a, b) => a - b);
  const middle = Math.floor(ordered.length / 2);
  return ordered.length % 2 === 0
    ? (ordered[middle - 1] + ordered[middle]) / 2
    : ordered[middle];
}

function makeIncident(scenario: Scenario): SecurityIncident {
  const detail = SCENARIO_DETAILS[scenario];
  return {
    incidentId: `demo-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
    timestamp: new Date().toISOString(),
    serviceId: scenarioService[scenario],
    gate: detail.gate,
    severity: detail.severity,
    threat: detail.threat,
    redactedFields: detail.fields,
    summary: detail.summary,
  };
}

function applyScenario(
  services: ServiceTelemetry[],
  scenario: Scenario | null,
): ServiceTelemetry[] {
  if (!scenario) {
    return services.map((service) => ({ ...service, gateStatus: "NOMINAL" }));
  }
  const target = scenarioService[scenario];
  return services.map((service) => {
    if (service.id !== target) return service;
    const threat = SCENARIO_DETAILS[scenario].threat;
    return {
      ...service,
      requestsPerMinute:
        scenario === "BULK_SCRAPE_BURST"
          ? Math.round(service.requestsPerMinute * 3.8)
          : service.requestsPerMinute,
      rowsReturned:
        scenario === "BULK_SCRAPE_BURST"
          ? Math.round(service.rowsReturned * 4.2)
          : service.rowsReturned,
      riskScore: threat === "BEHAVIORAL_DRIFT" || threat === "PII_SCHEMA_VIOLATION" ? 0.73 : 0.98,
      gateStatus:
        threat === "BLAST_RADIUS_VIOLATION" || threat === "BULK_SCRAPE_BURST"
          ? "BLOCKED"
          : "MASKED",
    };
  });
}

export function useSentinelTelemetry() {
  const [telemetry, setTelemetry] = useState<SentinelTelemetry>({
    services: DEMO_SERVICES,
    incidents: [],
    metrics: DEFAULT_METRICS,
    threat: "NOMINAL",
    connection: "DEMO",
    activeScenario: null,
    payloadDiff: null,
  });
  const [simulationPending, setSimulationPending] = useState(false);
  const activeScenarioRef = useRef<Scenario | null>(null);
  const localIncidents = useRef<SecurityIncident[]>([]);

  useEffect(() => {
    let disposed = false;
    let timer: number | undefined;

    const poll = async () => {
      const controller = new AbortController();
      try {
        const [overview, incidents] = await Promise.all([
          fetchOverview(controller.signal),
          fetchIncidents(controller.signal),
        ]);
        if (disposed) return;
        const liveServices = normalizeServices(overview);
        const hasLiveSamples = liveServices.some((service) => service.requestsPerMinute > 0);
        const baseServices = hasLiveSamples ? liveServices : DEMO_SERVICES;
        const allIncidents = [...localIncidents.current, ...incidents]
          .filter((incident, index, list) =>
            list.findIndex((other) => other.incidentId === incident.incidentId) === index,
          )
          .sort((a, b) => b.timestamp.localeCompare(a.timestamp))
          .slice(0, 50);
        const scenario = activeScenarioRef.current;
        setTelemetry((current) => ({
          services: applyScenario(baseServices, scenario),
          incidents: allIncidents,
          metrics: {
            totalQueries: hasLiveSamples
              ? overview.total_queries_inspected ?? current.metrics.totalQueries
              : current.metrics.totalQueries + Math.round(14 + Math.random() * 8),
            piiMasked: hasLiveSamples
              ? overview.blocked_pii_field_count ?? current.metrics.piiMasked
              : Math.max(
                  overview.blocked_pii_field_count ?? current.metrics.piiMasked,
                  current.metrics.piiMasked,
                ),
            blockedProbes: hasLiveSamples
              ? overview.blocked_probe_count ?? current.metrics.blockedProbes
              : current.metrics.blockedProbes,
            medianLatencyMs: hasLiveSamples
              ? overview.median_latency_ms ?? median(liveServices.map((service) => service.latencyMs))
              : Math.max(12, current.metrics.medianLatencyMs + (Math.random() - 0.5) * 1.8),
          },
          threat: scenario ? SCENARIO_DETAILS[scenario].threat : "NOMINAL",
          connection: hasLiveSamples ? "LIVE" : "DEMO",
          activeScenario: scenario,
          payloadDiff: current.payloadDiff,
        }));
      } catch {
        if (disposed) return;
        setTelemetry((current) => ({
          ...current,
          services: applyScenario(DEMO_SERVICES, activeScenarioRef.current),
          incidents: localIncidents.current.slice(0, 50),
          metrics: {
            ...current.metrics,
            totalQueries: current.metrics.totalQueries + Math.round(14 + Math.random() * 8),
            medianLatencyMs: Math.max(
              12,
              current.metrics.medianLatencyMs + (Math.random() - 0.5) * 1.8,
            ),
          },
          threat: activeScenarioRef.current
            ? SCENARIO_DETAILS[activeScenarioRef.current].threat
            : "NOMINAL",
          connection: "OFFLINE",
          activeScenario: activeScenarioRef.current,
        }));
      }
      if (!disposed) timer = window.setTimeout(poll, 2000);
    };

    void poll();
    return () => {
      disposed = true;
      if (timer !== undefined) window.clearTimeout(timer);
    };
  }, []);

  const simulate = useCallback(async (scenario: Scenario | "RESET_NORMAL") => {
    if (scenario !== "RESET_NORMAL") setSimulationPending(true);
    const fallbackIncident = scenario === "RESET_NORMAL" ? null : makeIncident(scenario);
    try {
      if (scenario === "RESET_NORMAL") {
        activeScenarioRef.current = null;
      } else {
        activeScenarioRef.current = scenario;
      }
      setTelemetry((current) => {
        const nextScenario = scenario === "RESET_NORMAL" ? null : scenario;
        const newMetrics = { ...current.metrics };
        if (current.connection !== "LIVE") {
          if (scenario === "LATERAL_BOUNDARY_PROBE") newMetrics.blockedProbes += 1;
          if (scenario === "PII_SCHEMA_LEAK") newMetrics.piiMasked += 2;
        }
        return {
          ...current,
          services: applyScenario(current.services, nextScenario),
          metrics: newMetrics,
          threat: nextScenario ? SCENARIO_DETAILS[nextScenario].threat : "NOMINAL",
          activeScenario: nextScenario,
        };
      });
      const response = await requestScenario(scenario);
      if (response.payload_diff) {
        setTelemetry((current) => ({
          ...current,
          payloadDiff: response.payload_diff ?? null,
        }));
      }
    } catch {
      if (fallbackIncident) {
        localIncidents.current = [fallbackIncident, ...localIncidents.current].slice(0, 50);
      }
      setTelemetry((current) => ({
        ...current,
        incidents: fallbackIncident
          ? [fallbackIncident, ...current.incidents].slice(0, 50)
          : current.incidents,
        connection: "OFFLINE",
      }));
    } finally {
      setSimulationPending(false);
    }
  }, []);

  return { telemetry, simulate, simulationPending };
}
