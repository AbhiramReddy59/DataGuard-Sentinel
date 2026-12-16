import { ChevronDown, ChevronRight, ShieldAlert } from "lucide-react";
import { Fragment, useState } from "react";
import type { SecurityIncident } from "../types/sentinel";

interface IncidentTableProps {
  incidents: SecurityIncident[];
  serviceFilter: string | null;
}

function formatTime(timestamp: string): string {
  return new Intl.DateTimeFormat("en-AU", {
    timeZone: "Australia/Brisbane",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  }).format(new Date(timestamp));
}

function redactedFieldsForDisplay(incident: SecurityIncident): string {
  if (incident.redactedFields.length) return incident.redactedFields.join(", ");
  const match = incident.summary.match(/Detected and handled PII fields:\s*(.+)$/);
  return match?.[1] ?? "None";
}

export default function IncidentTable({
  incidents,
  serviceFilter,
}: IncidentTableProps) {
  const [expandedIds, setExpandedIds] = useState<Set<string>>(() => new Set());

  const toggleIncident = (incidentId: string) => {
    setExpandedIds((current) => {
      const next = new Set(current);
      if (next.has(incidentId)) next.delete(incidentId);
      else next.add(incidentId);
      return next;
    });
  };

  return (
    <section className="audit-card" aria-label="Immutable audit trail">
      <div className="audit-heading">
        <div>
          <span className="eyebrow">SECURITY EVENTS</span>
          <h2>Immutable audit trail</h2>
        </div>
        <div className="audit-meta">
          {serviceFilter && <span className="filter-chip">{serviceFilter}</span>}
          <span className="audit-count">{String(incidents.length).padStart(2, "0")} EVENTS</span>
        </div>
      </div>
      <div className="audit-table-wrap">
        <table className="audit-table">
          <thead>
            <tr>
              <th className="expand-col" aria-label="Inspect payload" />
              <th>Timestamp · Brisbane (AEST)</th>
              <th>Service</th>
              <th>Control gate</th>
              <th>Severity</th>
              <th>Audit detail</th>
            </tr>
          </thead>
          <tbody>
            {incidents.map((incident) => {
              const isExpanded = expandedIds.has(incident.incidentId);
              return (
                <Fragment key={incident.incidentId}>
                  <tr
                    className={`incident-row ${incident.severity.toLowerCase()}`}
                    data-incident-id={incident.incidentId}
                  >
                    <td className="expand-col">
                      <button
                        type="button"
                        className="expand-button"
                        aria-label={`${isExpanded ? "Collapse" : "Expand"} ${incident.serviceId} incident`}
                        aria-expanded={isExpanded}
                        onClick={() => toggleIncident(incident.incidentId)}
                      >
                        {isExpanded ? <ChevronDown size={13} /> : <ChevronRight size={13} />}
                      </button>
                    </td>
                    <td className="mono incident-time">{formatTime(incident.timestamp)}</td>
                    <td className="mono incident-service">{incident.serviceId}</td>
                    <td><span className="gate-chip">{incident.gate}</span></td>
                    <td><span className={`severity-pill ${incident.severity.toLowerCase()}`}>{incident.severity}</span></td>
                    <td>
                      <button
                        type="button"
                        className="incident-summary"
                        onClick={() => toggleIncident(incident.incidentId)}
                      >
                        {incident.redactedFields.length > 0
                          ? redactedFieldsForDisplay(incident)
                          : incident.summary}
                      </button>
                    </td>
                  </tr>
                  {isExpanded && (
                    <tr className="inspection-row">
                      <td colSpan={6}>
                        <div className="inspection-detail">
                          <div>
                            <span className="eyebrow">EVENT PAYLOAD</span>
                            <pre>{JSON.stringify({
                              incident_id: incident.incidentId,
                              service_id: incident.serviceId,
                              gate: incident.gate,
                              threat: incident.threat,
                              redacted_fields: incident.redactedFields,
                              summary: incident.summary,
                            }, null, 2)}</pre>
                          </div>
                          <p>
                            <span className="eyebrow">REDACTED FIELDS</span><br />
                            {redactedFieldsForDisplay(incident)}
                            <br /><br />
                            {incident.summary}
                          </p>
                        </div>
                      </td>
                    </tr>
                  )}
                </Fragment>
              );
            })}
            {incidents.length === 0 && (
              <tr>
                <td colSpan={6} className="empty-audit">
                  <ShieldAlert size={15} />
                  {serviceFilter
                    ? `No security events for ${serviceFilter}.`
                    : "No active security events. All control gates are monitoring baseline traffic."}
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
}
