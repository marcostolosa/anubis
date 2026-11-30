import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import {
  Bot,
  Crosshair,
  Maximize2,
  Minimize2,
  Plus,
  ShieldAlert,
  Sparkles,
  Square,
  Terminal,
  X,
} from "lucide-react";

import type { GraphNode, GraphView, NodeKind, NodeStatus, TranscriptEvent } from "../types";

/**
 * Mapa mental do run: arvore pai -> filho (orchestrator -> agentes -> findings/
 * alvos) montada a partir das arestas do dual-graph. Layout tidy-tree da esquerda
 * para a direita, conectores curvos, estado por cor + forma + rotulo (nunca so
 * cor), realce da cadeia causal ao selecionar, colapso de subarvores e pan/zoom.
 * Render em SVG (sem WebGL): leve, nitido e legivel no claro e no escuro.
 *
 * Edicao pelo operador: arrastar nos (reposicionar), anotar um no na barra lateral
 * e dar ORDENS ao master pelo grafo (nova tarefa / parar agente) - que viram
 * mensagens no canal operador->master (o master decide e despacha).
 */

const KIND_LABEL: Record<NodeKind, string> = {
  orchestrator: "Orchestrator",
  agent: "Agente",
  target: "Alvo",
  finding: "Finding",
};
const STATUS_LABEL: Record<NodeStatus, string> = {
  pending: "pendente",
  running: "ativo",
  done: "concluído",
  failed: "falhou",
};
const KIND_COLOR: Record<NodeKind, string> = {
  orchestrator: "#e7b84f",
  agent: "#38bdf8",
  target: "#c6d2de",
  finding: "#f0476a",
};
const STATUS_COLOR: Record<NodeStatus, string> = {
  pending: "#6b7280",
  running: "#38bdf8",
  done: "#34d399",
  failed: "#f0476a",
};
const KIND_ICON: Record<NodeKind, typeof Bot> = {
  orchestrator: Sparkles,
  agent: Bot,
  target: Crosshair,
  finding: ShieldAlert,
};

//: Papeis de tarefa que o operador pode criar pelo grafo (ordem ao master).
const TASK_ROLES = ["recon", "exploit", "post_exploit", "reporter", "retester"] as const;

// Geometria do layout (coordenadas do mundo, pre-transform).
const NODE_W = 188;
const NODE_H = 46;
const COL_GAP = 104; // folga horizontal entre niveis
const ROW_GAP = 20; // folga vertical entre folhas
const COL = NODE_W + COL_GAP;
const ROW = NODE_H + ROW_GAP;

interface Placed {
  node: GraphNode;
  x: number;
  y: number;
  depth: number;
  childCount: number; // filhos diretos (visiveis ou nao), para o badge de colapso
}
interface Link {
  id: string;
  from: Placed;
  to: Placed;
}
interface Layout {
  placed: Placed[];
  links: Link[];
  byId: Map<string, Placed>;
  bounds: { minX: number; minY: number; maxX: number; maxY: number };
}

/** Constroi a arvore a partir das arestas (primeiro pai vence) e posiciona tidy-tree. */
function buildLayout(data: GraphView, collapsed: Set<string>): Layout {
  const nodes = data.nodes;
  const byNode = new Map(nodes.map((n) => [n.id, n]));
  const children = new Map<string, string[]>();
  const parent = new Map<string, string>();
  for (const e of data.edges) {
    if (!byNode.has(e.source) || !byNode.has(e.target)) continue;
    if (parent.has(e.target)) continue; // mantem arvore: 1 pai por no
    if (e.target === e.source) continue;
    parent.set(e.target, e.source);
    const list = children.get(e.source) ?? [];
    list.push(e.target);
    children.set(e.source, list);
  }

  // Raiz = orchestrator; fallback para o primeiro no.
  const root = nodes.find((n) => n.kind === "orchestrator") ?? nodes[0];
  // Nos sem pai (fora o root) penduram no root para nunca sumirem do mapa.
  for (const n of nodes) {
    if (n.id !== root?.id && !parent.has(n.id)) {
      parent.set(n.id, root.id);
      const list = children.get(root.id) ?? [];
      list.push(n.id);
      children.set(root.id, list);
    }
  }

  const placed: Placed[] = [];
  const byId = new Map<string, Placed>();
  let nextLeaf = 0;
  const seen = new Set<string>();

  const place = (id: string, depth: number): Placed => {
    const node = byNode.get(id)!;
    const kids = (children.get(id) ?? []).filter((k) => byNode.has(k));
    const expanded = !collapsed.has(id) && kids.length > 0;
    let y: number;
    if (expanded) {
      const placedKids = kids.map((k) => (seen.has(k) ? byId.get(k)! : place(k, depth + 1)));
      y = (placedKids[0].y + placedKids[placedKids.length - 1].y) / 2;
    } else {
      y = nextLeaf * ROW;
      nextLeaf += 1;
    }
    const p: Placed = { node, x: depth * COL, y, depth, childCount: kids.length };
    placed.push(p);
    byId.set(id, p);
    seen.add(id);
    return p;
  };

  if (root) {
    seen.add(root.id);
    place(root.id, 0);
  }

  const links: Link[] = [];
  for (const [src, kids] of children) {
    if (collapsed.has(src)) continue;
    const from = byId.get(src);
    if (!from) continue;
    for (const k of kids) {
      const to = byId.get(k);
      if (to) links.push({ id: `${src}->${k}`, from, to });
    }
  }

  let minX = 0;
  let minY = 0;
  let maxX = 0;
  let maxY = 0;
  if (placed.length) {
    minX = Math.min(...placed.map((p) => p.x));
    minY = Math.min(...placed.map((p) => p.y));
    maxX = Math.max(...placed.map((p) => p.x + NODE_W));
    maxY = Math.max(...placed.map((p) => p.y + NODE_H));
  }
  return { placed, links, byId, bounds: { minX, minY, maxX, maxY } };
}

/** Ancestrais + descendentes de um no (a cadeia causal a realcar). */
function causalChain(data: GraphView, id: string): Set<string> {
  const parent = new Map<string, string>();
  const children = new Map<string, string[]>();
  for (const e of data.edges) {
    if (!parent.has(e.target)) parent.set(e.target, e.source);
    const l = children.get(e.source) ?? [];
    l.push(e.target);
    children.set(e.source, l);
  }
  const chain = new Set<string>([id]);
  let up: string | undefined = id;
  while (up && parent.has(up)) {
    up = parent.get(up);
    if (up) chain.add(up);
  }
  const stack = [id];
  while (stack.length) {
    const cur = stack.pop()!;
    for (const c of children.get(cur) ?? []) {
      if (!chain.has(c)) {
        chain.add(c);
        stack.push(c);
      }
    }
  }
  return chain;
}

/** Uma linha curta descrevendo um evento do agente, para a barra de detalhe. */
function eventLine(ev: TranscriptEvent): string | null {
  const one = (s: string, max = 70) => {
    const line = (s.split("\n").find((l) => l.trim()) ?? "").trim();
    return line.length > max ? line.slice(0, max - 1) + "…" : line;
  };
  switch (ev.kind) {
    case "tool_call": {
      if (ev.tool === "shell") {
        try {
          const a = JSON.parse(ev.args ?? "{}");
          return `$ ${one(String(a.command ?? a.cmd ?? ""))}`;
        } catch {
          return "$ comando";
        }
      }
      if (ev.tool === "agent_finish") return "concluiu";
      if (ev.tool === "thinking") return "raciocínio";
      return ev.tool ? `ferramenta: ${ev.tool}` : null;
    }
    case "message":
      return ev.text?.trim() ? one(ev.text) : null;
    case "agent_spawn":
      return `despachou ${ev.role ?? "agente"}`;
    case "agent_fail":
      return `falhou: ${one(ev.summary ?? ev.reason ?? "", 50)}`;
    case "ask_operator":
      return "perguntou ao operador";
    case "phase_changed":
      return `fase: ${ev.phase ?? "?"}`;
    default:
      return null;
  }
}

function NodeDetail({
  node,
  events,
  note,
  onChangeNote,
  onStop,
  onClose,
}: {
  node: GraphNode;
  events: TranscriptEvent[];
  note: string;
  onChangeNote: (v: string) => void;
  onStop?: () => void;
  onClose: () => void;
}) {
  const own = node.agent
    ? events.filter((e) => (e.agent || "orchestrator") === node.agent)
    : [];
  const lines: { t: string; ts: string }[] = [];
  for (let i = own.length - 1; i >= 0 && lines.length < 8; i--) {
    const l = eventLine(own[i]);
    if (l) lines.push({ t: l, ts: own[i].ts });
  }
  const canStop = node.kind === "agent" && node.status === "running" && !!onStop;
  return (
    <div className="absolute right-3 top-3 bottom-3 z-10 flex w-72 flex-col rounded-lg border border-line-strong bg-surface/95 p-3.5 shadow-panel backdrop-blur">
      <div className="flex items-start justify-between gap-2">
        <div className="min-w-0">
          <p className="label text-gold/80">{KIND_LABEL[node.kind] ?? node.kind}</p>
          <p className="mt-0.5 break-words text-sm font-semibold text-ink">{node.label}</p>
        </div>
        <button onClick={onClose} className="btn-quiet p-1" aria-label="Fechar detalhe">
          <X className="h-3.5 w-3.5" />
        </button>
      </div>
      <dl className="mt-2.5 space-y-1 text-xs">
        <div className="flex justify-between gap-2">
          <dt className="text-ink-faint">Estado</dt>
          <dd className="flex items-center gap-1.5 text-ink-muted">
            <span
              className="h-2 w-2 rounded-full"
              style={{ backgroundColor: STATUS_COLOR[node.status] ?? "#6b7280" }}
            />
            {STATUS_LABEL[node.status] ?? node.status}
          </dd>
        </div>
        {node.role && (
          <div className="flex justify-between gap-2">
            <dt className="text-ink-faint">Papel</dt>
            <dd className="font-mono text-ink-muted">{node.role}</dd>
          </div>
        )}
        {node.severity && (
          <div className="flex justify-between gap-2">
            <dt className="text-ink-faint">Severidade</dt>
            <dd className="uppercase text-ink-muted">{node.severity}</dd>
          </div>
        )}
        <div className="flex justify-between gap-2">
          <dt className="text-ink-faint">ID</dt>
          <dd className="truncate font-mono text-ink-faint">{node.id}</dd>
        </div>
      </dl>

      {node.agent && lines.length > 0 && (
        <div className="mt-3 flex min-h-0 flex-1 flex-col">
          <p className="label mb-1 flex items-center gap-1.5 text-ink-faint">
            <Terminal className="h-3 w-3" /> Atividade recente
          </p>
          <div className="min-h-0 flex-1 space-y-1 overflow-y-auto pr-1">
            {lines.map((l, i) => (
              <div key={i} className="flex items-baseline gap-1.5 text-[11px]">
                <span className="shrink-0 font-mono text-ink-faint">
                  {new Date(l.ts).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}
                </span>
                <span className="min-w-0 break-words font-mono text-ink-muted">{l.t}</span>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Anotacao do operador (local, por no). */}
      <div className="mt-3">
        <p className="label mb-1 text-ink-faint">Anotação</p>
        <textarea
          value={note}
          onChange={(e) => onChangeNote(e.target.value)}
          placeholder="nota do operador sobre este nó…"
          className="field h-14 w-full resize-none text-[11px]"
        />
      </div>

      {canStop && (
        <button
          onClick={onStop}
          className="mt-2 flex items-center justify-center gap-1.5 rounded-md border border-sev-high/40 px-2 py-1.5 text-[11px] text-sev-high hover:bg-sev-high/10"
        >
          <Square className="h-3 w-3" /> Parar agente (ordem ao master)
        </button>
      )}
      {node.agent && <p className="mt-2 text-[10px] text-ink-faint">O console está filtrado neste agente.</p>}
    </div>
  );
}

interface View {
  tx: number;
  ty: number;
  k: number;
}

export function AgentGraph({
  data,
  events = [],
  onSelectAgent,
  expanded = false,
  onToggleExpand,
  onOperatorOrder,
}: {
  data: GraphView | null;
  events?: TranscriptEvent[];
  onSelectAgent?: (agent: string | null) => void;
  expanded?: boolean;
  onToggleExpand?: () => void;
  //: Ordem do operador pelo grafo (nova tarefa / parar agente) -> vai pro master.
  onOperatorOrder?: (text: string) => void;
}) {
  const wrapRef = useRef<HTMLDivElement>(null);
  const [size, setSize] = useState({ w: 800, h: 360 });
  const [collapsed, setCollapsed] = useState<Set<string>>(new Set());
  const [selected, setSelected] = useState<GraphNode | null>(null);
  const [view, setView] = useState<View>({ tx: 0, ty: 0, k: 1 });
  //: Posicoes arrastadas pelo operador (sobrepoem o layout automatico), por no.
  const [positions, setPositions] = useState<Map<string, { x: number; y: number }>>(new Map());
  //: Anotacoes do operador por no (locais a sessao).
  const [notes, setNotes] = useState<Map<string, string>>(new Map());
  const [showNewTask, setShowNewTask] = useState(false);
  const [taskRole, setTaskRole] = useState<string>("recon");
  const [taskObjective, setTaskObjective] = useState("");
  const userMoved = useRef(false);
  const drag = useRef<{ x: number; y: number; tx: number; ty: number } | null>(null);
  const nodeDrag = useRef<{ id: string; px: number; py: number; ox: number; oy: number; moved: boolean } | null>(null);
  const justDragged = useRef(false);

  const layout = useMemo(
    () => (data ? buildLayout(data, collapsed) : null),
    [data, collapsed],
  );
  const chain = useMemo(
    () => (data && selected ? causalChain(data, selected.id) : null),
    [data, selected],
  );

  // Coordenada efetiva de um no: a posicao arrastada, senao a do layout.
  const ePos = useCallback(
    (p: Placed) => positions.get(p.node.id) ?? { x: p.x, y: p.y },
    [positions],
  );

  useEffect(() => {
    onSelectAgent?.(selected?.agent ?? null);
  }, [selected, onSelectAgent]);

  // Mantem a selecao coerente quando o grafo muda (no sumiu).
  useEffect(() => {
    if (selected && data && !data.nodes.some((n) => n.id === selected.id)) setSelected(null);
  }, [data, selected]);

  // Tamanho do container.
  useLayoutEffect(() => {
    const el = wrapRef.current;
    if (!el) return;
    const ro = new ResizeObserver(() => {
      setSize({ w: el.clientWidth, h: el.clientHeight });
    });
    ro.observe(el);
    setSize({ w: el.clientWidth, h: el.clientHeight });
    return () => ro.disconnect();
  }, []);

  const fit = useCallback(() => {
    if (!layout || layout.placed.length === 0) return;
    const { minX, minY, maxX, maxY } = layout.bounds;
    const bw = Math.max(1, maxX - minX);
    const bh = Math.max(1, maxY - minY);
    const pad = 36;
    const k = Math.min((size.w - pad * 2) / bw, (size.h - pad * 2) / bh, 1.15);
    const tx = (size.w - bw * k) / 2 - minX * k;
    const ty = (size.h - bh * k) / 2 - minY * k;
    setView({ tx, ty, k });
  }, [layout, size]);

  // Auto-fit enquanto o operador nao mexeu manualmente (segue o grafo ao vivo).
  useEffect(() => {
    if (!userMoved.current) fit();
  }, [fit]);

  const resetFit = useCallback(() => {
    userMoved.current = false;
    fit();
  }, [fit]);

  // Zoom com a roda, ancorado no cursor (wheel nativo nao-passivo).
  useEffect(() => {
    const el = wrapRef.current;
    if (!el) return;
    const onWheel = (e: WheelEvent) => {
      e.preventDefault();
      userMoved.current = true;
      setView((v) => {
        const factor = Math.exp(-e.deltaY * 0.0015);
        const k = Math.min(2.4, Math.max(0.2, v.k * factor));
        const rect = el.getBoundingClientRect();
        const cx = e.clientX - rect.left;
        const cy = e.clientY - rect.top;
        return {
          k,
          tx: cx - ((cx - v.tx) / v.k) * k,
          ty: cy - ((cy - v.ty) / v.k) * k,
        };
      });
    };
    el.addEventListener("wheel", onWheel, { passive: false });
    return () => el.removeEventListener("wheel", onWheel);
  }, []);

  const onPointerDown = (e: React.PointerEvent) => {
    if (e.button !== 0) return;
    drag.current = { x: e.clientX, y: e.clientY, tx: view.tx, ty: view.ty };
    (e.target as Element).setPointerCapture?.(e.pointerId);
  };
  const onPointerMove = (e: React.PointerEvent) => {
    const nd = nodeDrag.current;
    if (nd) {
      if (Math.abs(e.clientX - nd.px) + Math.abs(e.clientY - nd.py) > 2) nd.moved = true;
      const dx = (e.clientX - nd.px) / view.k;
      const dy = (e.clientY - nd.py) / view.k;
      setPositions((prev) => new Map(prev).set(nd.id, { x: nd.ox + dx, y: nd.oy + dy }));
      return;
    }
    const d = drag.current;
    if (!d) return;
    const dx = e.clientX - d.x;
    const dy = e.clientY - d.y;
    if (Math.abs(dx) + Math.abs(dy) > 2) userMoved.current = true;
    setView((v) => ({ ...v, tx: d.tx + dx, ty: d.ty + dy }));
  };
  const endDrag = () => {
    if (nodeDrag.current) {
      justDragged.current = nodeDrag.current.moved;
      nodeDrag.current = null;
      return;
    }
    drag.current = null;
  };

  const onNodePointerDown = (e: React.PointerEvent, p: Placed) => {
    if (e.button !== 0) return;
    e.stopPropagation();
    const cur = ePos(p);
    userMoved.current = true;
    nodeDrag.current = { id: p.node.id, px: e.clientX, py: e.clientY, ox: cur.x, oy: cur.y, moved: false };
    (e.target as Element).setPointerCapture?.(e.pointerId);
  };

  const toggleCollapse = (id: string) => {
    userMoved.current = true;
    setCollapsed((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const submitNewTask = () => {
    const obj = taskObjective.trim();
    if (!obj || !onOperatorOrder) return;
    onOperatorOrder(`[tarefa do operador] crie um agente ${taskRole} para: ${obj}`);
    setTaskObjective("");
    setShowNewTask(false);
  };

  const stopNode = (node: GraphNode) => {
    if (!onOperatorOrder || !node.agent) return;
    onOperatorOrder(`[ordem do operador] pare o agente ${node.agent}`);
  };

  if (!layout || layout.placed.length === 0) {
    return (
      <div className="flex h-full w-full items-center justify-center text-sm text-ink-faint">
        Aguardando a topologia dos agentes...
      </div>
    );
  }

  return (
    <div ref={wrapRef} className="relative h-full w-full overflow-hidden">
      <svg
        className="h-full w-full cursor-grab touch-none select-none active:cursor-grabbing"
        onPointerDown={onPointerDown}
        onPointerMove={onPointerMove}
        onPointerUp={endDrag}
        onPointerLeave={endDrag}
      >
        <g transform={`translate(${view.tx},${view.ty}) scale(${view.k})`}>
          {/* Conectores pai -> filho (curva de bezier horizontal). */}
          {layout.links.map((l) => {
            const a = ePos(l.from);
            const b = ePos(l.to);
            const x1 = a.x + NODE_W;
            const y1 = a.y + NODE_H / 2;
            const x2 = b.x;
            const y2 = b.y + NODE_H / 2;
            const mid = (x1 + x2) / 2;
            const inChain = chain ? chain.has(l.from.node.id) && chain.has(l.to.node.id) : false;
            const live = l.to.node.status === "running";
            const stroke = chain && !inChain ? "#2a2f3a" : live ? STATUS_COLOR.running : inChain ? "#f0b43f" : "#3a4150";
            return (
              <path
                key={l.id}
                d={`M${x1},${y1} C${mid},${y1} ${mid},${y2} ${x2},${y2}`}
                fill="none"
                stroke={stroke}
                strokeWidth={inChain ? 2 : 1.4}
                strokeOpacity={chain && !inChain ? 0.5 : 0.9}
                strokeDasharray={live ? "5 4" : undefined}
              >
                {live && (
                  <animate attributeName="stroke-dashoffset" from="18" to="0" dur="0.9s" repeatCount="indefinite" />
                )}
              </path>
            );
          })}

          {/* Nos. */}
          {layout.placed.map((p) => {
            const n = p.node;
            const pos = ePos(p);
            const kindColor = KIND_COLOR[n.kind] ?? "#8aa0b4";
            const statusColor = STATUS_COLOR[n.status] ?? "#6b7280";
            const Icon = KIND_ICON[n.kind] ?? Bot;
            const dim = chain ? !chain.has(n.id) : false;
            const isSel = selected?.id === n.id;
            const running = n.status === "running";
            const isCollapsed = collapsed.has(n.id);
            const hasNote = (notes.get(n.id) ?? "").trim().length > 0;
            return (
              <g
                key={n.id}
                transform={`translate(${pos.x},${pos.y})`}
                opacity={dim ? 0.32 : 1}
                className="cursor-pointer"
                onPointerDown={(e) => onNodePointerDown(e, p)}
                onClick={(e) => {
                  e.stopPropagation();
                  if (justDragged.current) {
                    justDragged.current = false;
                    return;
                  }
                  setSelected((cur) => (cur?.id === n.id ? null : n));
                }}
              >
                {running && (
                  <rect
                    x={-3}
                    y={-3}
                    width={NODE_W + 6}
                    height={NODE_H + 6}
                    rx={11}
                    fill="none"
                    stroke={STATUS_COLOR.running}
                    strokeWidth={1.5}
                    opacity={0.5}
                  >
                    <animate attributeName="opacity" values="0.15;0.6;0.15" dur="1.6s" repeatCount="indefinite" />
                  </rect>
                )}
                <rect
                  width={NODE_W}
                  height={NODE_H}
                  rx={9}
                  fill="#121620"
                  stroke={isSel ? "#f0b43f" : kindColor}
                  strokeWidth={isSel ? 2 : 1.25}
                  strokeOpacity={isSel ? 1 : 0.65}
                />
                {/* Faixa de tipo a esquerda. */}
                <rect width={4} height={NODE_H} rx={2} fill={kindColor} />
                {hasNote && (
                  <circle cx={NODE_W - 12} cy={10} r={3.5} fill="#e7b84f">
                    <title>anotado pelo operador</title>
                  </circle>
                )}
                <foreignObject x={12} y={5} width={NODE_W - 20} height={NODE_H - 10}>
                  <div className="flex h-full w-full items-center gap-2">
                    <Icon className="h-4 w-4 shrink-0" style={{ color: kindColor }} />
                    <div className="min-w-0 flex-1 leading-tight">
                      <div className="truncate text-[12.5px] font-semibold text-ink">{n.label}</div>
                      <div className="flex items-center gap-1 truncate">
                        <span className="h-1.5 w-1.5 shrink-0 rounded-full" style={{ backgroundColor: statusColor }} />
                        <span className="truncate font-mono text-[10px] text-ink-faint">
                          {n.role ? `${n.role} · ` : ""}
                          {STATUS_LABEL[n.status] ?? n.status}
                        </span>
                      </div>
                    </div>
                  </div>
                </foreignObject>
                {/* Botao de colapso/expansao quando ha filhos. */}
                {p.childCount > 0 && (
                  <g
                    transform={`translate(${NODE_W - 2},${NODE_H / 2})`}
                    onPointerDown={(e) => e.stopPropagation()}
                    onClick={(e) => {
                      e.stopPropagation();
                      toggleCollapse(n.id);
                    }}
                  >
                    <circle r={9} fill="#0b0e14" stroke={kindColor} strokeWidth={1.2} />
                    <text textAnchor="middle" dominantBaseline="central" fontSize={12} fill="#c6d2de">
                      {isCollapsed ? "+" : "−"}
                    </text>
                    {isCollapsed && p.childCount > 0 && (
                      <text x={14} textAnchor="start" dominantBaseline="central" fontSize={10} fill="#6b7280">
                        {p.childCount}
                      </text>
                    )}
                  </g>
                )}
              </g>
            );
          })}
        </g>
      </svg>

      {/* Controles (fit + expandir + nova tarefa). Quando um no esta selecionado o
          painel de detalhe (w-72) abre a direita: deslocamos os controles para a
          esquerda DELE (ainda no topo-direita), nunca para left-4 - la fica o badge
          "ao vivo"/nos do pai, que os controles cobriam. */}
      <div className={`absolute top-4 z-20 flex gap-1 ${selected ? "right-[19.5rem]" : "right-4"}`}>
        <button onClick={resetFit} title="Ajustar à tela (e soltar posições)" className="btn-quiet rounded-md p-1.5">
          <Crosshair className="h-3.5 w-3.5" />
        </button>
        {onOperatorOrder && (
          <button
            onClick={() => setShowNewTask((v) => !v)}
            title="Nova tarefa (ordem ao master)"
            className="btn-quiet rounded-md p-1.5"
          >
            <Plus className="h-3.5 w-3.5" />
          </button>
        )}
        {onToggleExpand && (
          <button
            onClick={onToggleExpand}
            title={expanded ? "Recolher painel" : "Expandir painel"}
            className="btn-quiet rounded-md p-1.5"
          >
            {expanded ? <Minimize2 className="h-3.5 w-3.5" /> : <Maximize2 className="h-3.5 w-3.5" />}
          </button>
        )}
      </div>

      {/* Form de nova tarefa (ordem ao master). */}
      {showNewTask && onOperatorOrder && (
        <div className={`absolute top-14 z-30 w-64 rounded-lg border border-line-strong bg-surface/95 p-3 shadow-panel backdrop-blur ${selected ? "right-[19.5rem]" : "right-4"}`}>
          <p className="label mb-2 text-gold/80">Nova tarefa → master</p>
          <select
            value={taskRole}
            onChange={(e) => setTaskRole(e.target.value)}
            className="field mb-2 w-full text-xs"
          >
            {TASK_ROLES.map((r) => (
              <option key={r} value={r}>
                {r}
              </option>
            ))}
          </select>
          <textarea
            value={taskObjective}
            onChange={(e) => setTaskObjective(e.target.value)}
            placeholder="objetivo da tarefa…"
            className="field mb-2 h-16 w-full resize-none text-xs"
          />
          <div className="flex justify-end gap-2">
            <button onClick={() => setShowNewTask(false)} className="btn-quiet text-xs">
              Cancelar
            </button>
            <button
              onClick={submitNewTask}
              disabled={!taskObjective.trim()}
              className="btn-primary px-3 py-1 text-xs"
            >
              Enviar ao master
            </button>
          </div>
        </div>
      )}

      {selected && (
        <NodeDetail
          node={selected}
          events={events}
          note={notes.get(selected.id) ?? ""}
          onChangeNote={(v) =>
            setNotes((prev) => new Map(prev).set(selected.id, v))
          }
          onStop={onOperatorOrder ? () => stopNode(selected) : undefined}
          onClose={() => setSelected(null)}
        />
      )}
    </div>
  );
}
