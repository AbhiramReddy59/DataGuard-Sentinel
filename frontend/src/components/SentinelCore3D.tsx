import { useEffect, useMemo, useRef, useState } from "react";
import { Canvas, useFrame, useThree } from "@react-three/fiber";
import { Environment, Html, Line, OrbitControls, Sparkles } from "@react-three/drei";
import type { OrbitControls as OrbitControlsImpl } from "three-stdlib";
import { CatmullRomCurve3, DoubleSide, PerspectiveCamera, Vector3 } from "three";
import type { Group, Mesh, MeshPhysicalMaterial } from "three";
import { gsap } from "gsap";
import type {
  CameraPreset,
  ServiceTelemetry,
  ThreatState,
} from "../types/sentinel";

interface SentinelCore3DProps {
  services: ServiceTelemetry[];
  threat: ThreatState;
  selectedService: string | null;
  onSelectService: (serviceId: string | null) => void;
  preset: CameraPreset;
  onPresetChange: (preset: CameraPreset) => void;
  incidentPulse: string;
}

const NODE_POSITIONS: Record<string, [number, number, number]> = {
  loyalty_service: [-4, 0.55, 2.2],
  warehouse_sync: [4, 0.55, 2.2],
  analytics_readonly: [-4, 0.55, -2.2],
  support_portal: [4, 0.55, -2.2],
};

const STATUS_COLORS = {
  good: "#10B981",
  warning: "#F59E0B",
  critical: "#F43F5E",
  metal: "#3F3F46",
};

function threatColor(threat: ThreatState): string {
  if (threat === "BLAST_RADIUS_VIOLATION" || threat === "BULK_SCRAPE_BURST") {
    return STATUS_COLORS.critical;
  }
  if (threat === "BEHAVIORAL_DRIFT" || threat === "PII_SCHEMA_VIOLATION") {
    return STATUS_COLORS.warning;
  }
  return STATUS_COLORS.good;
}

function routeColor(status: ServiceTelemetry["gateStatus"], threat: ThreatState): string {
  if (status === "BLOCKED") return STATUS_COLORS.critical;
  if (status === "MASKED") return STATUS_COLORS.warning;
  return threatColor(threat);
}

function InteractiveLabel({
  name,
  color,
  expanded,
  details,
}: {
  name: string;
  color: string;
  expanded: boolean;
  details?: string;
}) {
  const anchorRef = useRef<Group>(null);
  const badgeRef = useRef<HTMLDivElement>(null);
  const worldPosition = useMemo(() => new Vector3(), []);

  useFrame(({ camera }) => {
    if (!anchorRef.current || !badgeRef.current || !(camera instanceof PerspectiveCamera)) return;
    const distance = anchorRef.current.getWorldPosition(worldPosition).distanceTo(camera.position);
    const inverseDistanceScale =
      2 * Math.tan((camera.fov * Math.PI) / 360) * distance / 10;
    badgeRef.current.style.transform = `scale(${inverseDistanceScale})`;
  });

  return (
    <group ref={anchorRef}>
      <Html distanceFactor={10} center zIndexRange={[10, 0]} style={{ pointerEvents: "none" }}>
        <div
          ref={badgeRef}
          style={{
            display: "inline-flex",
            alignItems: "center",
            gap: 6,
            maxWidth: expanded ? 300 : 16,
            overflow: "hidden",
            padding: expanded ? "5px 8px" : 5,
            border: "1px solid rgba(255,255,255,0.12)",
            borderRadius: 999,
            background: "rgba(17,17,19,0.9)",
            color: "#F4F4F5",
            fontFamily: '"JetBrains Mono", monospace',
            fontSize: 11,
            lineHeight: 1.2,
            transformOrigin: "center",
            whiteSpace: "nowrap",
            transition: "max-width 180ms ease, padding 180ms ease",
          }}
        >
          <i
            style={{
              width: 6,
              height: 6,
              flex: "0 0 6px",
              borderRadius: "50%",
              background: color,
            }}
          />
          <span
            style={{
              maxWidth: expanded ? 190 : 0,
              overflow: "hidden",
              opacity: expanded ? 1 : 0,
              transition: "max-width 180ms ease, opacity 180ms ease",
            }}
          >
            {name}
          </span>
          {details && (
            <span
              style={{
                maxWidth: expanded ? 150 : 0,
                overflow: "hidden",
                borderLeft: expanded ? "1px solid rgba(255,255,255,0.14)" : "1px solid transparent",
                paddingLeft: expanded ? 7 : 0,
                color: "#A1A1AA",
                opacity: expanded ? 1 : 0,
                transition: "max-width 180ms ease, opacity 180ms ease, padding 180ms ease",
              }}
            >
              {details}
            </span>
          )}
        </div>
      </Html>
    </group>
  );
}

function setPointerCursor(active: boolean) {
  if (typeof document !== "undefined") {
    document.body.style.cursor = active ? "pointer" : "";
  }
}

function DataPacket({
  curve,
  color,
  offset,
}: {
  curve: CatmullRomCurve3;
  color: string;
  offset: number;
}) {
  const ref = useRef<Mesh>(null);

  useFrame(({ clock }) => {
    if (!ref.current) return;
    const progress = (clock.elapsedTime * 0.12 + offset) % 1;
    ref.current.position.copy(curve.getPointAt(progress));
  });

  return (
    <mesh ref={ref}>
      <sphereGeometry args={[0.065, 16, 16]} />
      <meshPhysicalMaterial
        color={color}
        emissive={color}
        emissiveIntensity={0.18}
        metalness={0.45}
        roughness={0.24}
        clearcoat={0.8}
      />
    </mesh>
  );
}

function ServiceNode({
  service,
  selected,
  threat,
  zoomed,
  onSelect,
}: {
  service: ServiceTelemetry;
  selected: boolean;
  threat: ThreatState;
  zoomed: boolean;
  onSelect: () => void;
}) {
  const ref = useRef<Mesh>(null);
  const ringRef = useRef<Mesh>(null);
  const [hovered, setHovered] = useState(false);
  const position = NODE_POSITIONS[service.id] ?? [0, 0, 0];
  const color = routeColor(service.gateStatus, threat);

  useFrame(({ clock }) => {
    if (ref.current) {
      ref.current.rotation.y += 0.003;
      ref.current.scale.setScalar(1 + Math.sin(clock.elapsedTime * 1.6) * 0.012);
    }
    if (ringRef.current) {
      ringRef.current.scale.setScalar(
        selected ? 1 + Math.sin(clock.elapsedTime * 3.8) * 0.045 : 1,
      );
    }
  });

  return (
    <group position={position}>
      <mesh
        ref={ref}
        onPointerOver={() => {
          setHovered(true);
          setPointerCursor(true);
        }}
        onPointerOut={() => {
          setHovered(false);
          setPointerCursor(false);
        }}
        onClick={(event) => {
          event.stopPropagation();
          onSelect();
        }}
      >
        <icosahedronGeometry args={[0.3, 2]} />
        <meshPhysicalMaterial
          color={selected ? "#F4F4F5" : STATUS_COLORS.metal}
          emissive={color}
          emissiveIntensity={0.12}
          metalness={0.72}
          roughness={0.25}
          clearcoat={0.7}
          clearcoatRoughness={0.2}
        />
      </mesh>
      <mesh
        ref={ringRef}
        rotation={[Math.PI / 2, 0, 0]}
        onPointerOver={() => {
          setHovered(true);
          setPointerCursor(true);
        }}
        onPointerOut={() => {
          setHovered(false);
          setPointerCursor(false);
        }}
      >
        <torusGeometry args={[0.45, selected ? 0.026 : 0.018, 12, 72]} />
        <meshPhysicalMaterial
          color={color}
          emissive={selected ? color : "#000000"}
          emissiveIntensity={selected ? 0.16 : 0}
          metalness={0.6}
          roughness={0.3}
          clearcoat={0.5}
        />
      </mesh>
      <group position={[0, 0.66, 0]}>
        <InteractiveLabel
          name={service.id}
          color={color}
          expanded={selected || hovered || zoomed}
          details={`${Math.round(service.requestsPerMinute).toLocaleString()} req/min · risk ${service.riskScore.toFixed(2)}`}
        />
      </group>
    </group>
  );
}

function GateRing({
  position,
  radius,
  color,
  rotation,
  onPointerOver,
  onPointerOut,
}: {
  position: [number, number, number];
  radius: number;
  color: string;
  rotation: [number, number, number];
  onPointerOver: () => void;
  onPointerOut: () => void;
}) {
  const ref = useRef<Mesh>(null);
  const materialRef = useRef<MeshPhysicalMaterial>(null);

  useFrame(({ clock }) => {
    if (ref.current) {
      ref.current.rotation.z += 0.001;
      ref.current.scale.setScalar(1 + Math.sin(clock.elapsedTime * 1.4) * 0.006);
    }
    if (materialRef.current && color === STATUS_COLORS.critical) {
      materialRef.current.emissiveIntensity =
        0.08 + (Math.sin(clock.elapsedTime * 5) + 1) * 0.08;
    }
  });

  return (
    <group position={position} rotation={rotation}>
      <mesh
        ref={ref}
        onPointerOver={() => {
          onPointerOver();
          setPointerCursor(true);
        }}
        onPointerOut={() => {
          onPointerOut();
          setPointerCursor(false);
        }}
      >
        <torusGeometry args={[radius, 0.075, 16, 112]} />
        <meshPhysicalMaterial
          ref={materialRef}
          color="#27272A"
          emissive={color}
          emissiveIntensity={0.08}
          metalness={0.84}
          roughness={0.25}
          clearcoat={0.82}
          clearcoatRoughness={0.18}
        />
      </mesh>
      <mesh
        onPointerOver={() => {
          onPointerOver();
          setPointerCursor(true);
        }}
        onPointerOut={() => {
          onPointerOut();
          setPointerCursor(false);
        }}
      >
        <torusGeometry args={[radius, 0.012, 8, 112]} />
        <meshPhysicalMaterial
          color={color}
          metalness={0.5}
          roughness={0.3}
        />
      </mesh>
    </group>
  );
}

function PacketRoute({
  service,
  color,
  index,
  selected,
}: {
  service: ServiceTelemetry;
  color: string;
  index: number;
  selected: boolean;
}) {
  const position = NODE_POSITIONS[service.id] ?? [0, 0, 0];
  const curve = useMemo(
    () => new CatmullRomCurve3([
      new Vector3(...position),
      new Vector3(position[0] * 0.64, 0.85, position[2] * 0.58),
      new Vector3(position[0] * 0.25, 0.9, position[2] * 0.24),
      new Vector3(0, 0.8, 0),
    ]),
    [service.id],
  );
  return (
    <>
      <Line
        points={curve.getPoints(56)}
        color={color}
        transparent
        opacity={selected ? 0.82 : 0.36}
        lineWidth={selected ? 1.6 : 1}
      />
      {[0, 0.5].map((offset) => (
        <DataPacket
          key={offset}
          curve={curve}
          color={color}
          offset={(offset + index * 0.13) % 1}
        />
      ))}
    </>
  );
}

function GridStage() {
  return (
    <mesh rotation={[-Math.PI / 2, 0, 0]} position={[0, -2.85, 0]}>
      <planeGeometry args={[22, 22]} />
      <shaderMaterial
        transparent
        depthWrite={false}
        vertexShader={`
          varying vec2 vUv;
          void main() {
            vUv = uv;
            gl_Position = projectionMatrix * modelViewMatrix * vec4(position, 1.0);
          }
        `}
        fragmentShader={`
          varying vec2 vUv;
          void main() {
            vec2 grid = abs(fract(vUv * 36.0 - 0.5) - 0.5);
            float line = 1.0 - step(0.035, min(grid.x, grid.y));
            float edge = length((vUv - 0.5) * 1.65);
            float fade = 1.0 - smoothstep(0.18, 0.72, edge);
            gl_FragColor = vec4(vec3(0.19, 0.19, 0.21), line * fade * 0.22);
          }
        `}
      />
    </mesh>
  );
}

function ThreatBurst({ active }: { active: boolean }) {
  const ref = useRef<Group>(null);
  const [visible, setVisible] = useState(false);

  useEffect(() => {
    if (!active) return;
    setVisible(true);
    const timeout = window.setTimeout(() => setVisible(false), 900);
    return () => window.clearTimeout(timeout);
  }, [active]);

  useFrame((_, delta) => {
    if (ref.current && visible) {
      ref.current.rotation.y += delta * 0.45;
      ref.current.scale.multiplyScalar(1 + delta * 0.3);
    }
  });

  if (!visible) return null;
  return (
    <group ref={ref} position={[0, 0.8, 0]}>
      <Sparkles count={22} scale={[2.8, 2.1, 2.8]} size={2.2} speed={0.6} color={STATUS_COLORS.critical} />
    </group>
  );
}

function CameraPresetController({
  preset,
  selectedService,
}: {
  preset: CameraPreset;
  selectedService: string | null;
}) {
  const { camera } = useThree();
  const controls = useRef<OrbitControlsImpl>(null);
  const previousPreset = useRef<CameraPreset | null>(null);
  const targets: Record<CameraPreset, { position: [number, number, number]; target: [number, number, number] }> = {
    Overview: { position: [7, 5.8, 8.2], target: [0, -0.25, 0] },
    "Gate Inspection": { position: [6.2, 4.8, 7.4], target: [0, 0.65, 0] },
    "Database Core": { position: [4.6, 3.2, 5.4], target: [0, -1.35, 0] },
  };

  useEffect(() => {
    const presetChanged = previousPreset.current !== preset;
    previousPreset.current = preset;
    const servicePosition = selectedService ? NODE_POSITIONS[selectedService] : undefined;
    const target = servicePosition
      ? [servicePosition[0] * 0.24, 0.3, servicePosition[2] * 0.24]
      : targets[preset].target;
    const timeline = gsap.timeline();
    if (presetChanged) {
      const destination = targets[preset];
      timeline.to(camera.position, {
        x: destination.position[0],
        y: destination.position[1],
        z: destination.position[2],
        duration: 0.45,
        ease: "power2.out",
      }, 0);
    }
    if (controls.current) {
      timeline.to(controls.current.target, {
        x: target[0],
        y: target[1],
        z: target[2],
        duration: 0.45,
        ease: "power2.out",
      }, 0);
    }
    return () => {
      timeline.kill();
    };
  }, [camera, preset, selectedService]);

  return (
    <OrbitControls
      ref={controls}
      makeDefault
      enableDamping
      enablePan={false}
      dampingFactor={0.08}
      minDistance={6.5}
      maxDistance={17}
      minPolarAngle={0.25}
      maxPolarAngle={Math.PI * 0.72}
    />
  );
}

function Scene({
  services,
  threat,
  selectedService,
  onSelectService,
  preset,
  incidentPulse,
}: Omit<SentinelCore3DProps, "onPresetChange">) {
  const isThreat = threat !== "NOMINAL";
  const color = threatColor(threat);
  const [cameraZoomed, setCameraZoomed] = useState(false);
  const cameraZoomedRef = useRef(false);
  const [gateHovered, setGateHovered] = useState(false);
  const [databaseHovered, setDatabaseHovered] = useState(false);
  const dbRoute = useMemo(
    () => new CatmullRomCurve3([
      new Vector3(0, 0.2, 0),
      new Vector3(0.28, -0.48, 0.1),
      new Vector3(0, -1.2, 0),
    ]),
    [],
  );

  useFrame(({ camera }) => {
    const zoomed = camera.position.length() < 9;
    if (cameraZoomedRef.current !== zoomed) {
      cameraZoomedRef.current = zoomed;
      setCameraZoomed(zoomed);
    }
  });

  const handleGatePointerOver = () => setGateHovered(true);
  const handleGatePointerOut = () => setGateHovered(false);

  return (
    <>
      <color attach="background" args={["#09090B"]} />
      <fog attach="fog" args={["#09090B", 11, 24]} />
      <ambientLight intensity={0.72} color="#E4E4E7" />
      <directionalLight position={[4, 8, 5]} intensity={2.2} color="#FAFAFA" />
      <directionalLight position={[-5, 3, -4]} intensity={0.75} color="#A1A1AA" />
      <Environment preset="city" />
      <GridStage />

      {services.map((service, index) => (
        <PacketRoute
          key={service.id}
          service={service}
          color={routeColor(service.gateStatus, threat)}
          index={index}
          selected={selectedService === service.id}
        />
      ))}
      <Line points={dbRoute.getPoints(36)} color={color} transparent opacity={0.42} lineWidth={1} />
      <DataPacket curve={dbRoute} color={color} offset={0} />
      <DataPacket curve={dbRoute} color={color} offset={0.5} />

      <group position={[0, 0.8, 0]}>
        <mesh
          rotation={[0.2, 0.2, 0]}
          onPointerOver={() => {
            setGateHovered(true);
            setPointerCursor(true);
          }}
          onPointerOut={() => {
            setGateHovered(false);
            setPointerCursor(false);
          }}
        >
          <icosahedronGeometry args={[0.58, 2]} />
          <meshPhysicalMaterial
            color="#27272A"
            emissive={color}
            emissiveIntensity={isThreat ? 0.16 : 0.06}
            metalness={0.82}
            roughness={0.25}
            clearcoat={0.7}
            clearcoatRoughness={0.2}
          />
        </mesh>
        <GateRing
          position={[0, 0.42, 0]}
          radius={0.83}
          color={color}
          rotation={[0, 0, 0]}
          onPointerOver={handleGatePointerOver}
          onPointerOut={handleGatePointerOut}
        />
        <GateRing
          position={[0, 0, 0]}
          radius={1.08}
          color={color}
          rotation={[Math.PI / 2, 0, 0]}
          onPointerOver={handleGatePointerOver}
          onPointerOut={handleGatePointerOut}
        />
        <GateRing
          position={[0, -0.42, 0]}
          radius={1.34}
          color={color}
          rotation={[0, Math.PI / 2, 0]}
          onPointerOver={handleGatePointerOver}
          onPointerOut={handleGatePointerOut}
        />
        <mesh
          position={[0, -0.95, 0]}
          onPointerOver={() => {
            setDatabaseHovered(true);
            setPointerCursor(true);
          }}
          onPointerOut={() => {
            setDatabaseHovered(false);
            setPointerCursor(false);
          }}
        >
          <cylinderGeometry args={[0.62, 0.75, 0.68, 48, 1, true]} />
          <meshPhysicalMaterial
            color="#18181B"
            metalness={0.88}
            roughness={0.24}
            clearcoat={0.75}
            clearcoatRoughness={0.2}
            side={DoubleSide}
          />
        </mesh>
        <mesh
          position={[0, -1.31, 0]}
          onPointerOver={() => {
            setDatabaseHovered(true);
            setPointerCursor(true);
          }}
          onPointerOut={() => {
            setDatabaseHovered(false);
            setPointerCursor(false);
          }}
        >
          <cylinderGeometry args={[0.77, 0.77, 0.1, 48]} />
          <meshPhysicalMaterial
            color="#3F3F46"
            metalness={0.9}
            roughness={0.23}
            clearcoat={0.6}
          />
        </mesh>
        <group position={[0, 2.05, 0]}>
          <InteractiveLabel
            name="Gate 1–3 Shield Core"
            color={color}
            expanded={gateHovered || cameraZoomed}
          />
        </group>
        <group position={[0, -0.65, 0]}>
          <InteractiveLabel
            name="TimescaleDB Vault"
            color={color}
            expanded={databaseHovered || cameraZoomed}
          />
        </group>
      </group>

      {services.map((service) => (
        <ServiceNode
          key={service.id}
          service={service}
          selected={selectedService === service.id}
          threat={threat}
          zoomed={cameraZoomed}
          onSelect={() => onSelectService(service.id)}
        />
      ))}

      <ThreatBurst
        active={
          threat === "BLAST_RADIUS_VIOLATION" ||
          threat === "BULK_SCRAPE_BURST" ||
          Boolean(incidentPulse)
        }
        key={incidentPulse || threat}
      />
      <CameraPresetController preset={preset} selectedService={selectedService} />
    </>
  );
}

export default function SentinelCore3D(props: SentinelCore3DProps) {
  const presets: CameraPreset[] = ["Overview", "Gate Inspection", "Database Core"];
  return (
    <section className="topology-view" aria-label="Interactive Sentinel network topology">
      <div className="topology-toolbar">
        <div className="topology-status">
          <span className="eyebrow">PIPELINE MAP</span>
          <span className={`topology-threat ${props.threat !== "NOMINAL" ? "alert" : ""}`}>
            <i /> {props.threat.replaceAll("_", " ")}
          </span>
        </div>
        <div className="camera-presets" aria-label="Camera presets">
          {presets.map((preset) => (
            <button
              type="button"
              key={preset}
              className={props.preset === preset ? "selected" : ""}
              onClick={() => props.onPresetChange(preset)}
            >
              {preset}
            </button>
          ))}
        </div>
      </div>
      <Canvas
        camera={{ position: [7, 5.8, 8.2], fov: 42, near: 0.1, far: 60 }}
        dpr={[1, 1.5]}
        gl={{ antialias: true, alpha: false, powerPreference: "high-performance" }}
      >
        <Scene {...props} />
      </Canvas>
      <div className="topology-legend" aria-label="Security control gates">
        <span><i className="gate-one" /> Gate 1 <b>Blast radius</b></span>
        <span><i className="gate-two" /> Gate 2 <b>PII minimisation</b></span>
        <span><i className="gate-three" /> Gate 3 <b>Behavioral anomaly</b></span>
      </div>
      <div className="topology-caption">
        <span>4 SERVICE IDENTITIES <b>·</b> 3 POLICY GATES</span>
        <span>DATABASE <strong>TIMESCALEDB</strong></span>
      </div>
    </section>
  );
}
