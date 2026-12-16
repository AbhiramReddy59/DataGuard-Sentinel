import { Activity, ArrowRight, LockKeyhole, ShieldCheck } from "lucide-react";
import type { PayloadDiffState, ServiceTelemetry, ThreatState } from "../types/sentinel";

interface PayloadDiffProps {
  service: ServiceTelemetry | undefined;
  serviceName: string;
  threat: ThreatState;
  connection: "LIVE" | "DEMO" | "OFFLINE";
  payloadDiff: PayloadDiffState | null;
}

function JsonInspector({
  governed,
  payload,
}: {
  governed: boolean;
  payload?: Record<string, unknown>;
}) {
  if (payload) {
    return <pre className="json-code">{JSON.stringify(payload, null, 2)}</pre>;
  }
  return (
    <pre className="json-code">
      <span className="json-punctuation">{"{"}</span>{"\n"}
      {"  "}<span className="json-key">"customer_id"</span><span className="json-punctuation">: </span>
      <span className="json-string">"C-10482"</span><span className="json-punctuation">,</span>{"\n"}
      {"  "}<span className="json-key">"dob"</span><span className="json-punctuation">: </span>
      <span className={governed ? "json-redacted" : "json-sensitive"}>
        {governed ? '"[REDACTED_DOB]"' : '"1994-08-19"'}
      </span><span className="json-punctuation">,</span>{"\n"}
      {"  "}<span className="json-key">"address"</span><span className="json-punctuation">: </span>
      <span className={governed ? "json-redacted" : "json-sensitive"}>
        {governed ? '"[REDACTED_ADDRESS]"' : '"42 Wallaby Way"'}
      </span><span className="json-punctuation">,</span>{"\n"}
      {"  "}<span className="json-key">"loyalty_tier"</span><span className="json-punctuation">: </span>
      <span className="json-string">"gold"</span>{"\n"}
      <span className="json-punctuation">{"}"}</span>
    </pre>
  );
}

function AnomalyChart({
  service,
  threat,
  connection,
}: {
  service: ServiceTelemetry | undefined;
  threat: ThreatState;
  connection: "LIVE" | "DEMO" | "OFFLINE";
}) {
  const fallback = [0.1, 0.12, 0.08, 0.17, 0.14, 0.22, 0.18, 0.27, 0.21, 0.24];
  const samples = service?.sparkline.length ? service.sparkline : fallback;
  const points = samples.map((value, index) => {
    const x = 14 + (index / Math.max(1, samples.length - 1)) * 232;
    const y = 82 - Math.min(1, Math.max(0, value)) * 68;
    return `${x},${y}`;
  }).join(" ");
  const score = service?.riskScore ?? 0.08;
  return (
    <section className="anomaly-card">
      <div className="anomaly-heading">
        <div>
          <span className="eyebrow">BEHAVIORAL MODEL</span>
          <h3>IsolationForest</h3>
        </div>
        <span className="anomaly-icon"><Activity size={14} /></span>
      </div>
      <div className="anomaly-score-row">
        <strong>{score.toFixed(2)}</strong>
        <span className="score-caption">current risk score</span>
      </div>
      <div className="chart-wrap" role="img" aria-label="Anomaly score trend and 8 sigma threshold">
        <svg viewBox="0 0 260 100" preserveAspectRatio="none">
          {[20, 45, 70].map((y) => (
            <line key={y} x1="14" x2="246" y1={y} y2={y} className="chart-grid" />
          ))}
          <line x1="14" x2="246" y1="27.6" y2="27.6" className="chart-threshold" />
          <polyline points={points} className="chart-line" />
        </svg>
      </div>
      <div className="chart-legend">
        <span><i className="legend-score" /> Anomaly score</span>
        <span><i className="legend-threshold" /> 8σ drift threshold</span>
      </div>
      <div className="anomaly-divider" />
      <div className="model-stat">
        <span>Selected domain</span>
        <strong>{service?.id ?? "loyalty_service"}</strong>
      </div>
      <div className="model-stat">
        <span>Gate 3 state</span>
        <strong className={threat === "BEHAVIORAL_DRIFT" ? "text-warning" : "text-good"}>
          {threat === "BEHAVIORAL_DRIFT" ? "DRIFT REVIEW" : "WITHIN BASELINE"}
        </strong>
      </div>
      <div className="model-footer">
        <div className="model-footnote">
          {connection === "LIVE" ? "Live telemetry sample" : "Illustrative demo sample"}
        </div>
        <div className="policy-decision">
          <span className="status-dot" />
          <span>POLICY DECISION <strong>ALLOW WITH REDACTION</strong></span>
        </div>
      </div>
    </section>
  );
}

export default function PayloadDiff({
  service,
  serviceName,
  threat,
  connection,
  payloadDiff,
}: PayloadDiffProps) {
  const isLive = connection === "LIVE";
  const changedFields = payloadDiff
    ? Object.keys(payloadDiff.upstream).filter(
        (key) =>
          JSON.stringify(payloadDiff.upstream[key]) !==
          JSON.stringify(payloadDiff.governed[key]),
      )
    : [];
  return (
    <div className="payload-workspace">
      <div className="payload-heading">
        <div>
          <span className="eyebrow">GATE 2 · PII MINIMISATION</span>
          <h1>Live payload &amp; redaction diff</h1>
          <p>Inspect governed output before it reaches downstream services.</p>
        </div>
        <div className="payload-context">
          <span className={`stream-chip ${isLive ? "live" : ""}`}><i /> {payloadDiff ? "LIVE SCENARIO" : isLive ? "LIVE STREAM" : "SAMPLE PREVIEW"}</span>
          <span className="payload-service">{serviceName}</span>
        </div>
      </div>

      <div className="inspector-layout">
        <div className="diff-column">
          <div className="diff-panels">
            <section className="diff-panel">
              <div className="diff-panel-heading">
                <span className="diff-source">UPSTREAM RESPONSE</span>
                <span className="diff-label">RAW · UNGOVERNED</span>
              </div>
              <JsonInspector governed={false} payload={payloadDiff?.upstream} />
            </section>
            <div className="diff-arrow" aria-hidden="true"><ArrowRight size={16} /></div>
            <section className="diff-panel governed-panel">
              <div className="diff-panel-heading">
                <span className="diff-source"><ShieldCheck size={13} /> GOVERNED OUTPUT</span>
                <span className="diff-label gate2-label">GATE 2 · MASKED</span>
              </div>
              <JsonInspector governed payload={payloadDiff?.governed} />
            </section>
          </div>

        </div>
        <AnomalyChart service={service} threat={threat} connection={connection} />
      </div>
      <div className="payload-foot">
        <div className="redaction-summary">
          <LockKeyhole size={14} />
          <span><strong>{payloadDiff ? changedFields.length : 2} fields minimised</strong> before egress</span>
          <span className="redaction-fields">
            {(payloadDiff ? changedFields : ["dob", "address"]).map((field) => (
              <code key={field}>{field}</code>
            ))}
          </span>
        </div>
        <span className="payload-sample-caption">
          {payloadDiff ? "LIVE INSPECTION · GATE RESULT" : "SYNTHETIC SCHEMA SAMPLE"}
        </span>
      </div>
    </div>
  );
}
