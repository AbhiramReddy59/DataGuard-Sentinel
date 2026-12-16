import {
  Activity,
  ArrowUpRight,
  Fingerprint,
  Gauge,
  RotateCcw,
  Shield,
  ShieldCheck,
  ShieldX,
  Siren,
  Zap,
} from "lucide-react";
import type { CounterRefs } from "../hooks/useGsapAnimations";
import type { Scenario, SentinelTelemetry } from "../types/sentinel";

const ATTACKS: Array<{
  scenario: Scenario;
  label: string;
  description: string;
  gate: string;
  icon: typeof Fingerprint;
}> = [
  {
    scenario: "PII_SCHEMA_LEAK",
    label: "PII Schema Leak",
    description: "DOB + address redaction",
    gate: "GATE_2",
    icon: Fingerprint,
  },
  {
    scenario: "LATERAL_BOUNDARY_PROBE",
    label: "Lateral Boundary Probe",
    description: "Cross-domain 403 block",
    gate: "GATE_1",
    icon: ShieldX,
  },
  {
    scenario: "BULK_SCRAPE_BURST",
    label: "Bulk Scrape Burst",
    description: "Isolation Forest spike",
    gate: "GATE_3",
    icon: Zap,
  },
  {
    scenario: "LOW_AND_SLOW_EXFIL",
    label: "Low & Slow Exfiltration",
    description: "8σ rolling drift",
    gate: "GATE_3",
    icon: Activity,
  },
];

interface HudOverlayProps {
  telemetry: SentinelTelemetry;
  counters: CounterRefs;
  clock: string;
  onExport: () => void;
}

export function HudOverlay({
  telemetry,
  counters,
  clock,
  onExport,
}: HudOverlayProps) {
  const isLive = telemetry.connection === "LIVE";
  return (
    <header className="app-header entrance-header">
      <a className="brand-lockup" href="/" aria-label="DataGuard Sentinel home">
        <span className="brand-mark"><Shield size={17} strokeWidth={1.8} /></span>
        <span className="brand-name">DataGuard Sentinel</span>
        <span className={`environment-badge ${isLive ? "live" : "simulation"}`}>
          <i /> {isLive ? "BRISBANE · LIVE STREAM" : "SIMULATION MODE"}
        </span>
      </a>

      <div className="header-right">
        <div className="header-kpis" aria-label="Live security metrics">
          <div className="header-kpi">
            <span>Queries</span>
            <strong ref={counters.queries}>0</strong>
          </div>
          <div className="header-kpi">
            <span>PII Redacted</span>
            <strong ref={counters.pii}>0</strong>
          </div>
          <div className="header-kpi">
            <span>Blocked</span>
            <strong ref={counters.blocked}>0</strong>
          </div>
          <div className="header-kpi latency-kpi">
            <span>p50 Latency</span>
            <strong><b ref={counters.latency}>0.0</b><small>ms</small></strong>
          </div>
        </div>
        <span className="header-time" title="Brisbane time (AEST, UTC+10)">{clock} BRISBANE</span>
        <button type="button" className="export-button" onClick={onExport}>
          <ArrowUpRight size={14} />
          <span>Export Audit CSV</span>
        </button>
      </div>
    </header>
  );
}

function StatusMark({ status }: { status: string }) {
  if (status === "BLOCKED") return <ShieldX size={13} />;
  if (status === "MASKED") return <Fingerprint size={13} />;
  return <ShieldCheck size={13} />;
}

interface ServiceHealthPanelProps {
  telemetry: SentinelTelemetry;
  selectedService: string | null;
  onSelectService: (serviceId: string) => void;
}

export function ServiceHealthPanel({
  telemetry,
  selectedService,
  onSelectService,
}: ServiceHealthPanelProps) {
  return (
    <section className="sidebar-section service-panel">
      <div className="sidebar-heading">
        <div>
          <span className="eyebrow">PIPELINE</span>
          <h2>Service identities</h2>
        </div>
        <span className="section-count">{telemetry.services.length.toString().padStart(2, "0")}</span>
      </div>
      <div className="service-list">
        {telemetry.services.map((service) => (
          <button
            type="button"
            key={service.id}
            aria-pressed={selectedService === service.id}
            className={`service-row ${service.gateStatus.toLowerCase()} ${selectedService === service.id ? "selected" : ""}`}
            onClick={() => onSelectService(service.id)}
          >
            <span className={`service-status ${service.gateStatus.toLowerCase()}`}>
              <StatusMark status={service.gateStatus} />
            </span>
            <span className="service-row-content">
              <span className="service-row-top">
                <strong>{service.id}</strong>
                <span className={`status-label ${service.gateStatus.toLowerCase()}`}>
                  <i /> {service.gateStatus}
                </span>
              </span>
              <span className="service-row-meta">
                <span>{Math.round(service.requestsPerMinute).toLocaleString()} req/min</span>
                <span>risk {service.riskScore.toFixed(2)}</span>
              </span>
              <span className="risk-track">
                <span
                  className={service.riskScore >= 0.8 ? "critical" : service.riskScore >= 0.45 ? "warning" : ""}
                  style={{ width: `${Math.min(100, Math.max(2, service.riskScore * 100))}%` }}
                />
              </span>
            </span>
          </button>
        ))}
      </div>
      {selectedService && (
        <button
          type="button"
          className="clear-filter"
          onClick={() => onSelectService(selectedService)}
        >
          Clear service filter
        </button>
      )}
    </section>
  );
}

interface AttackDeckProps {
  telemetry: SentinelTelemetry;
  onSimulate: (scenario: Scenario | "RESET_NORMAL") => void;
  simulationPending: boolean;
}

export function AttackDeck({
  telemetry,
  onSimulate,
  simulationPending,
}: AttackDeckProps) {
  return (
    <section className="sidebar-section exercise-panel">
      <div className="sidebar-heading exercise-heading">
        <div>
          <span className="eyebrow">CONTROL PLANE</span>
          <h2>Controlled exercises</h2>
        </div>
        <Siren size={15} />
      </div>
      <p className="exercise-caption">Fault &amp; attack injection</p>
      <div className="attack-list">
        {ATTACKS.map(({ scenario, label, description, gate, icon: Icon }, index) => (
          <button
            type="button"
            key={scenario}
            className={`attack-row ${telemetry.activeScenario === scenario ? "active" : ""}`}
            onClick={() => onSimulate(scenario)}
            disabled={simulationPending}
          >
            <span className="shortcut-badge">{String(index + 1).padStart(2, "0")}</span>
            <span className="attack-icon"><Icon size={15} /></span>
            <span className="attack-copy">
              <strong>{label}</strong>
              <small>{description}</small>
            </span>
            <span className="attack-gate">{gate}</span>
          </button>
        ))}
      </div>
      <button
        type="button"
        className="reset-button"
        onClick={() => onSimulate("RESET_NORMAL")}
        disabled={simulationPending || !telemetry.activeScenario}
      >
        <RotateCcw size={12} />
        Reset baseline
      </button>
      <div className="sidebar-model">
        <span><Gauge size={13} /> Isolation Forest</span>
        <span>8σ drift model</span>
      </div>
    </section>
  );
}
