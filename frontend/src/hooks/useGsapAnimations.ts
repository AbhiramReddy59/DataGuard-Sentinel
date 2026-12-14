import { useEffect, useRef } from "react";
import type { RefObject } from "react";
import { gsap } from "gsap";
import type { SecurityIncident, SentinelMetrics } from "../types/sentinel";

export interface CounterRefs {
  queries: RefObject<HTMLSpanElement>;
  pii: RefObject<HTMLSpanElement>;
  blocked: RefObject<HTMLSpanElement>;
  latency: RefObject<HTMLSpanElement>;
}

export function useGsapAnimations(
  metrics: SentinelMetrics,
  incidents: SecurityIncident[],
) {
  const rootRef = useRef<HTMLElement>(null);
  const queriesRef = useRef<HTMLSpanElement>(null);
  const piiRef = useRef<HTMLSpanElement>(null);
  const blockedRef = useRef<HTMLSpanElement>(null);
  const latencyRef = useRef<HTMLSpanElement>(null);
  const previousIncidentId = useRef<string | null>(null);

  useEffect(() => {
    if (!rootRef.current) return;
    const context = gsap.context(() => {
      gsap.from(".entrance-header", {
        y: -6,
        opacity: 0,
        duration: 0.25,
        ease: "power2.out",
      });
      gsap.from(".sidebar", {
        x: -8,
        opacity: 0,
        duration: 0.25,
        delay: 0.04,
        ease: "power2.out",
      });
      gsap.from(".view-card", {
        y: 5,
        opacity: 0,
        duration: 0.25,
        delay: 0.06,
        ease: "power2.out",
      });
      gsap.from(".audit-card", {
        y: 5,
        opacity: 0,
        duration: 0.25,
        delay: 0.08,
        ease: "power2.out",
      });
    }, rootRef);
    return () => context.revert();
  }, []);

  useEffect(() => {
    const values: Array<[HTMLSpanElement | null, number, number]> = [
      [queriesRef.current, metrics.totalQueries, 0],
      [piiRef.current, metrics.piiMasked, 0],
      [blockedRef.current, metrics.blockedProbes, 0],
      [latencyRef.current, metrics.medianLatencyMs, 1],
    ];
    const context = gsap.context(() => {
      values.forEach(([element, value, decimals]) => {
        if (!element) return;
        const counter = { innerText: Number(element.dataset.value ?? 0) };
        gsap.to(counter, {
          innerText: value,
          duration: 0.25,
          ease: "power2.out",
          snap: { innerText: decimals === 0 ? 1 : 0.1 },
          onUpdate: () => {
            element.innerText = counter.innerText.toLocaleString("en-AU", {
              minimumFractionDigits: decimals,
              maximumFractionDigits: decimals,
            });
          },
        });
        element.dataset.value = String(value);
      });
    }, rootRef);
    return () => context.revert();
  }, [metrics.blockedProbes, metrics.medianLatencyMs, metrics.piiMasked, metrics.totalQueries]);

  useEffect(() => {
    const newest = incidents[0];
    if (!newest || newest.incidentId === previousIncidentId.current) return;
    previousIncidentId.current = newest.incidentId;
    const context = gsap.context(() => {
      const row = rootRef.current?.querySelector<HTMLElement>(
        `[data-incident-id="${CSS.escape(newest.incidentId)}"]`,
      );
      if (!row) return;
      const timeline = gsap.timeline();
      timeline
        .fromTo(
          row,
          { borderLeftColor: newest.severity === "CRITICAL" ? "#f43f5e" : "#f59e0b" },
          { borderLeftColor: "rgba(0, 0, 0, 0)", duration: 0.25, ease: "power2.out" },
        );
    }, rootRef);
    return () => context.revert();
  }, [incidents]);

  return {
    rootRef,
    counters: {
      queries: queriesRef,
      pii: piiRef,
      blocked: blockedRef,
      latency: latencyRef,
    },
  };
}
