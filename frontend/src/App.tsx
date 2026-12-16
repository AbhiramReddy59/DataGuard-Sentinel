import { lazy, Suspense, useEffect, useMemo, useRef, useState } from "react";
import { gsap } from "gsap";
import { exportIncidentsCsv } from "./api/client";
import { HudOverlay, ServiceHealthPanel, AttackDeck } from "./components/HudOverlay";
import IncidentTable from "./components/IncidentTable";
import PayloadDiff from "./components/PayloadDiff";
import { useGsapAnimations } from "./hooks/useGsapAnimations";
import { useSentinelTelemetry } from "./hooks/useSentinelTelemetry";
import type { CameraPreset } from "./types/sentinel";

const SentinelCore3D = lazy(() => import("./components/SentinelCore3D"));

type CenterTab = "payload" | "topology";

function brisbaneClock(): string {
  return new Intl.DateTimeFormat("en-AU", {
    timeZone: "Australia/Brisbane",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  }).format(new Date());
}

export default function App() {
  const { telemetry, simulate, simulationPending } = useSentinelTelemetry();
  const [clock, setClock] = useState(brisbaneClock);
  const [selectedService, setSelectedService] = useState<string | null>(null);
  const [preset, setPreset] = useState<CameraPreset>("Overview");
  const [activeTab, setActiveTab] = useState<CenterTab>("payload");
  const tabContentRef = useRef<HTMLDivElement>(null);
  const { rootRef, counters } = useGsapAnimations(
    telemetry.metrics,
    telemetry.incidents,
  );
  const selectedTelemetry = telemetry.services.find(
    (service) => service.id === selectedService,
  );
  const toggleServiceSelection = (serviceId: string | null) => {
    setSelectedService((current) => current === serviceId ? null : serviceId);
  };
  const filteredIncidents = useMemo(
    () => selectedService
      ? telemetry.incidents.filter((incident) => incident.serviceId === selectedService)
      : telemetry.incidents,
    [selectedService, telemetry.incidents],
  );
  const newestIncident = telemetry.incidents[0]?.incidentId ?? "";

  useEffect(() => {
    const timer = window.setInterval(() => setClock(brisbaneClock()), 1000);
    return () => window.clearInterval(timer);
  }, []);

  useEffect(() => {
    const panel = tabContentRef.current;
    if (!panel) return;
    const context = gsap.context(() => {
      gsap.fromTo(
        panel,
        { opacity: 0.4, y: 4 },
        { opacity: 1, y: 0, duration: 0.25, ease: "power2.out" },
      );
    });
    return () => context.revert();
  }, [activeTab]);

  return (
    <main className="app-shell" ref={rootRef}>
      <HudOverlay
        telemetry={telemetry}
        counters={counters}
        clock={clock}
        onExport={() => void exportIncidentsCsv(telemetry.incidents)}
      />

      <div className="workspace">
        <aside className="sidebar">
          <ServiceHealthPanel
            telemetry={telemetry}
            selectedService={selectedService}
            onSelectService={toggleServiceSelection}
          />
          <AttackDeck
            telemetry={telemetry}
            onSimulate={simulate}
            simulationPending={simulationPending}
          />
          <div className="sidebar-foot">
            <span className="status-dot" />
            <span>PRIVATE PIPELINE FABRIC</span>
            <span className="sidebar-foot-model">ISOLATION FOREST · R42</span>
          </div>
        </aside>

        <section className="center-column">
          <section className="view-card" aria-label="Pipeline inspection workspace">
            <div className="view-toolbar">
              <div className="view-tabs" role="tablist" aria-label="Pipeline views">
                <button
                  type="button"
                  id="payload-tab"
                  role="tab"
                  aria-controls="view-panel"
                  aria-selected={activeTab === "payload"}
                  className={activeTab === "payload" ? "view-tab active" : "view-tab"}
                  onClick={() => setActiveTab("payload")}
                >
                  Live Payload &amp; Redaction Diff
                </button>
                <button
                  type="button"
                  id="topology-tab"
                  role="tab"
                  aria-controls="view-panel"
                  aria-selected={activeTab === "topology"}
                  className={activeTab === "topology" ? "view-tab active" : "view-tab"}
                  onClick={() => setActiveTab("topology")}
                >
                  3D Pipeline Topology
                </button>
              </div>
              <span className="view-clock"><span className="status-dot" /> BRISBANE {clock}</span>
            </div>
            <div
              className="view-content"
              id="view-panel"
              role="tabpanel"
              aria-labelledby={activeTab === "payload" ? "payload-tab" : "topology-tab"}
              ref={tabContentRef}
            >
              {activeTab === "payload" ? (
                <PayloadDiff
                  service={selectedTelemetry}
                  serviceName={selectedService ?? "loyalty_service"}
                  threat={telemetry.threat}
                  connection={telemetry.connection}
                  payloadDiff={telemetry.payloadDiff}
                />
              ) : (
                <Suspense fallback={<div className="topology-loading" role="status">Loading 3D pipeline...</div>}>
                  <SentinelCore3D
                    services={telemetry.services}
                    threat={telemetry.threat}
                    selectedService={selectedService}
                    onSelectService={toggleServiceSelection}
                    preset={preset}
                    onPresetChange={setPreset}
                    incidentPulse={newestIncident}
                  />
                </Suspense>
              )}
            </div>
          </section>

          <IncidentTable
            incidents={filteredIncidents}
            serviceFilter={selectedService}
          />
        </section>
      </div>
    </main>
  );
}
