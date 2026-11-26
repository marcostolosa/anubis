import * as THREE from "three";

import type { GraphNode, GraphView } from "../types";

const COLORS = {
  gold: 0xe7b84f,
  cyan: 0x38bdf8,
  cyanDim: 0x27617a,
  slate: 0xc6d2de,
  pending: 0x3a4a5a,
  failed: 0xf0476a,
  critical: 0xf0476a,
  high: 0xff8a3d,
  medium: 0xe8c14a,
  low: 0x5fa8d3,
  info: 0x64748b,
};

function nodeColor(node: GraphNode): number {
  if (node.kind === "orchestrator") return COLORS.gold;
  if (node.kind === "target") return COLORS.slate;
  if (node.kind === "finding") return COLORS[node.severity ?? "info"];
  // agente: cor pelo estado
  if (node.status === "failed") return COLORS.failed;
  if (node.status === "pending") return COLORS.pending;
  if (node.status === "done") return COLORS.cyanDim;
  return COLORS.cyan;
}

function nodeRadius(node: GraphNode): number {
  if (node.kind === "orchestrator") return 1.5;
  if (node.kind === "target") return 0.85;
  if (node.kind === "finding") return 0.7;
  return 0.95;
}

function glowTexture(): THREE.Texture {
  const size = 128;
  const canvas = document.createElement("canvas");
  canvas.width = canvas.height = size;
  const ctx = canvas.getContext("2d");
  if (ctx) {
    const grad = ctx.createRadialGradient(size / 2, size / 2, 0, size / 2, size / 2, size / 2);
    grad.addColorStop(0, "rgba(255,255,255,0.9)");
    grad.addColorStop(0.25, "rgba(255,255,255,0.35)");
    grad.addColorStop(1, "rgba(255,255,255,0)");
    ctx.fillStyle = grad;
    ctx.fillRect(0, 0, size, size);
  }
  const texture = new THREE.Texture(canvas);
  texture.needsUpdate = true;
  return texture;
}

interface Pulse {
  sprite: THREE.Sprite;
  from: THREE.Vector3;
  to: THREE.Vector3;
  t: number;
  speed: number;
}

interface LiveNode {
  mesh: THREE.Mesh;
  glow: THREE.Sprite;
  base: number;
  running: boolean;
}

export interface AgentScene {
  setData: (data: GraphView) => void;
  dispose: () => void;
}

export function createAgentScene(container: HTMLElement): AgentScene {
  const reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  const scene = new THREE.Scene();
  const camera = new THREE.PerspectiveCamera(46, 1, 0.1, 300);
  camera.position.set(0, 9, 34);
  camera.lookAt(0, 2, 0);

  const renderer = new THREE.WebGLRenderer({ antialias: true, alpha: true, powerPreference: "low-power" });
  renderer.setPixelRatio(Math.min(window.devicePixelRatio, 2));
  renderer.domElement.style.display = "block";
  renderer.domElement.style.width = "100%";
  renderer.domElement.style.height = "100%";
  container.appendChild(renderer.domElement);

  const group = new THREE.Group();
  scene.add(group);

  // Campo de estrelas para profundidade.
  const starGeo = new THREE.BufferGeometry();
  const starCount = 420;
  const starPos = new Float32Array(starCount * 3);
  for (let i = 0; i < starCount; i += 1) {
    starPos[i * 3] = (Math.random() - 0.5) * 160;
    starPos[i * 3 + 1] = (Math.random() - 0.5) * 120;
    starPos[i * 3 + 2] = (Math.random() - 0.5) * 160;
  }
  starGeo.setAttribute("position", new THREE.BufferAttribute(starPos, 3));
  const stars = new THREE.Points(
    starGeo,
    new THREE.PointsMaterial({ color: 0x9fb2c4, size: 0.25, transparent: true, opacity: 0.4 }),
  );
  scene.add(stars);

  const glow = glowTexture();
  const sphereGeo = new THREE.SphereGeometry(1, 24, 24);

  let liveNodes: LiveNode[] = [];
  let pulses: Pulse[] = [];
  let disposed = false;

  function disposeMaterial(material: THREE.Material | THREE.Material[]): void {
    if (Array.isArray(material)) material.forEach((m) => m.dispose());
    else material.dispose();
  }

  function clearGroup(): void {
    for (const child of [...group.children]) {
      group.remove(child);
      if (child instanceof THREE.Mesh) {
        if (child.geometry !== sphereGeo) child.geometry.dispose();
        disposeMaterial(child.material);
      } else if (child instanceof THREE.Line) {
        child.geometry.dispose();
        disposeMaterial(child.material);
      } else if (child instanceof THREE.Sprite) {
        disposeMaterial(child.material);
      }
    }
    liveNodes = [];
    pulses = [];
  }

  function layout(nodes: GraphNode[]): Map<string, THREE.Vector3> {
    const pos = new Map<string, THREE.Vector3>();
    const agents = nodes.filter((n) => n.kind === "agent");
    const findings = nodes.filter((n) => n.kind === "finding");
    for (const node of nodes) {
      if (node.kind === "orchestrator") pos.set(node.id, new THREE.Vector3(0, 2, 0));
      else if (node.kind === "target") pos.set(node.id, new THREE.Vector3(0, 9.5, 0));
    }
    agents.forEach((node, i) => {
      const a = (i / Math.max(agents.length, 1)) * Math.PI * 2 + 0.4;
      pos.set(node.id, new THREE.Vector3(Math.cos(a) * 11, 2 + Math.sin(a * 1.7) * 1.2, Math.sin(a) * 11));
    });
    findings.forEach((node, i) => {
      const a = (i / Math.max(findings.length, 1)) * Math.PI * 2 + 0.9;
      pos.set(node.id, new THREE.Vector3(Math.cos(a) * 18, 2 + ((i % 3) - 1) * 3.2, Math.sin(a) * 18));
    });
    return pos;
  }

  function setData(data: GraphView): void {
    clearGroup();
    const pos = layout(data.nodes);
    const byId = new Map(data.nodes.map((n) => [n.id, n] as const));

    // Arestas primeiro (ficam atras dos nos).
    for (const edge of data.edges) {
      const from = pos.get(edge.source);
      const to = pos.get(edge.target);
      if (!from || !to) continue;
      const geo = new THREE.BufferGeometry().setFromPoints([from, to]);
      const child = byId.get(edge.target);
      const active = child?.status === "running";
      const line = new THREE.Line(
        geo,
        new THREE.LineBasicMaterial({
          color: active ? COLORS.cyan : 0x33465a,
          transparent: true,
          opacity: active ? 0.7 : 0.32,
        }),
      );
      group.add(line);

      if (active && pulses.length < 28) {
        const sprite = new THREE.Sprite(
          new THREE.SpriteMaterial({ map: glow, color: COLORS.cyan, transparent: true, blending: THREE.AdditiveBlending, depthWrite: false }),
        );
        sprite.scale.setScalar(1.6);
        group.add(sprite);
        pulses.push({ sprite, from: from.clone(), to: to.clone(), t: Math.random(), speed: 0.5 + Math.random() * 0.3 });
      }
    }

    // Nos.
    for (const node of data.nodes) {
      const p = pos.get(node.id);
      if (!p) continue;
      const color = nodeColor(node);
      const radius = nodeRadius(node);
      const mesh = new THREE.Mesh(
        sphereGeo,
        new THREE.MeshBasicMaterial({ color }),
      );
      mesh.position.copy(p);
      mesh.scale.setScalar(radius);
      group.add(mesh);

      const halo = new THREE.Sprite(
        new THREE.SpriteMaterial({ map: glow, color, transparent: true, opacity: node.kind === "orchestrator" ? 0.85 : 0.6, blending: THREE.AdditiveBlending, depthWrite: false }),
      );
      halo.position.copy(p);
      halo.scale.setScalar(radius * (node.kind === "orchestrator" ? 7 : 4.6));
      group.add(halo);

      liveNodes.push({ mesh, glow: halo, base: radius, running: node.status === "running" });
    }
  }

  const resizeObserver = new ResizeObserver(() => resize());
  resizeObserver.observe(container);
  function resize(): void {
    const w = container.clientWidth || 1;
    const h = container.clientHeight || 1;
    renderer.setSize(w, h, false);
    camera.aspect = w / h;
    camera.updateProjectionMatrix();
  }
  resize();

  const clock = new THREE.Clock();
  let raf = 0;
  function tick(): void {
    if (disposed) return;
    const dt = Math.min(clock.getDelta(), 0.05);
    const time = clock.elapsedTime;
    if (!reduceMotion) group.rotation.y += dt * 0.14;
    stars.rotation.y += dt * 0.01;

    for (const node of liveNodes) {
      if (node.running && !reduceMotion) {
        const s = node.base * (1 + Math.sin(time * 3.4) * 0.12);
        node.mesh.scale.setScalar(s);
        const mat = node.glow.material as THREE.SpriteMaterial;
        mat.opacity = 0.5 + (Math.sin(time * 3.4) + 1) * 0.2;
      }
    }

    for (const pulse of pulses) {
      if (!reduceMotion) pulse.t = (pulse.t + dt * pulse.speed) % 1;
      pulse.sprite.position.lerpVectors(pulse.from, pulse.to, pulse.t);
      const mat = pulse.sprite.material as THREE.SpriteMaterial;
      mat.opacity = Math.sin(pulse.t * Math.PI) * 0.9;
    }

    camera.position.x = Math.sin(time * 0.12) * 3;
    camera.lookAt(0, 2.5, 0);
    renderer.render(scene, camera);
    raf = requestAnimationFrame(tick);
  }
  tick();

  function dispose(): void {
    disposed = true;
    cancelAnimationFrame(raf);
    resizeObserver.disconnect();
    clearGroup();
    sphereGeo.dispose();
    starGeo.dispose();
    (stars.material as THREE.Material).dispose();
    glow.dispose();
    renderer.dispose();
    if (renderer.domElement.parentNode === container) container.removeChild(renderer.domElement);
  }

  return { setData, dispose };
}
