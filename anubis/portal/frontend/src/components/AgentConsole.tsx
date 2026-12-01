import { type FormEvent, type ReactNode, useEffect, useRef, useState } from "react";
import {
  AlertTriangle,
  Bot,
  Brain,
  Camera,
  ChevronRight,
  CircleCheck,
  Crosshair,
  FileText,
  Flag,
  Globe,
  MessageSquare,
  Pause,
  ShieldHalf,
  Square,
  StickyNote,
  Target,
  Terminal,
  Wrench,
} from "lucide-react";

import { api, ApiError } from "../api";
import type { TranscriptEvent } from "../types";
import { Markdown } from "./Markdown";

type Icon = typeof Terminal;

const TOOL_META: Record<string, { icon: Icon; color: string; label: string }> = {
  shell: { icon: Terminal, color: "text-emerald-400", label: "Terminal" },
  thinking: { icon: Brain, color: "text-purple-400", label: "Raciocínio" },
  notes: { icon: StickyNote, color: "text-amber-400", label: "Nota" },
  graph_tools: { icon: Crosshair, color: "text-cyan-400", label: "Grafo" },
  agents_graph: { icon: Bot, color: "text-cyan-400", label: "Agentes" },
  load_skill: { icon: Wrench, color: "text-emerald-400", label: "Skill" },
  finish: { icon: Flag, color: "text-ok", label: "Conclusão" },
  agent_finish: { icon: Flag, color: "text-cyan-400", label: "Agente concluiu" },
  proxy_flows: { icon: Globe, color: "text-cyan-400", label: "Tráfego HTTP (proxy)" },
  screenshot: { icon: Camera, color: "text-amber-400", label: "Screenshot" },
  read_output: { icon: FileText, color: "text-ink-muted", label: "Ler saída" },
  ask_operator: { icon: MessageSquare, color: "text-gold", label: "Pergunta ao operador" },
};
const TOOL_FALLBACK = { icon: Wrench, color: "text-ink-faint", label: "Ferramenta" };

function parseArgs(raw?: string): Record<string, unknown> {
  if (!raw) return {};
  try {
    const v = JSON.parse(raw);
    return v && typeof v === "object" ? (v as Record<string, unknown>) : { value: v };
  } catch {
    return { __raw: raw };
  }
}

function cleanOutput(text: string): string {
  // eslint-disable-next-line no-control-regex
  return text.replace(/\x1b\[[0-9;]*m/g, "").replace(/\r/g, "").trimEnd();
}

function firstLine(text: string, max = 96): string {
  const line = (text.split("\n").find((l) => l.trim()) ?? "").trim();
  return line.length > max ? line.slice(0, max - 1) + "…" : line;
}

/** Bloco mono que QUEBRA a linha e nunca estica a tela (base64 gigante inclusive). */
function OutputBlock({ text, tone = "out" }: { text: string; tone?: "out" | "cmd" | "error" }) {
  const [open, setOpen] = useState(false);
  const lines = text.split("\n");
  const long = lines.length > 10;
  const shown = open || !long ? text : lines.slice(0, 10).join("\n");
  const color =
    tone === "cmd" ? "text-ink" : tone === "error" ? "text-sev-high" : "text-ink-muted";
  return (
    <div className="mt-1.5 min-w-0">
      <pre
        className={`w-full min-w-0 max-w-full overflow-hidden whitespace-pre-wrap break-all rounded-md border border-line/60 bg-base/70 px-3 py-2 font-mono text-[12px] leading-relaxed ${color}`}
      >
        {tone === "cmd" && <span className="select-none text-gold-bright">$ </span>}
        {shown}
      </pre>
      {long && (
        <button
          onClick={() => setOpen(!open)}
          className="mt-0.5 text-[11px] text-cyan hover:text-cyan/80"
        >
          {open ? "mostrar menos" : `mostrar mais (${lines.length} linhas)`}
        </button>
      )}
    </div>
  );
}

/* ---------------- um evento = uma linha colapsada (expande no clique) ---------------- */

interface Row {
  icon: Icon;
  color: string;
  summary: ReactNode;
  detail: ReactNode | null; // null = sem expandir
  defaultOpen?: boolean; // raciocinio/notas ja nascem abertos; o resto, colapsado
}

function toolRow(ev: TranscriptEvent, output?: string): Row {
  const tool = ev.tool ?? "";
  const meta = TOOL_META[tool] ?? TOOL_FALLBACK;
  const parsed = parseArgs(ev.args);
  let primary = "";
  if (tool === "shell") primary = String(parsed.command ?? parsed.cmd ?? "");
  else if (tool === "thinking") primary = String(parsed.thought ?? parsed.content ?? "");
  else if (tool === "notes") primary = String(parsed.note ?? parsed.content ?? "");
  else if (parsed.__raw) primary = String(parsed.__raw);
  else if (ev.args) primary = JSON.stringify(parsed);
  const out = output ? cleanOutput(output) : "";

  const markdownTool = tool === "thinking" || tool === "notes";
  const detail: ReactNode =
    markdownTool ? (
      primary ? <Markdown text={primary} /> : null
    ) : (
      <>
        {primary && <OutputBlock text={primary} tone="cmd" />}
        {out && <OutputBlock text={out} />}
      </>
    );

  return {
    icon: meta.icon,
    color: meta.color,
    summary: (
      <>
        <span className={`font-medium ${meta.color}`}>{meta.label}</span>
        {primary && <span className="truncate text-ink-muted"> · {firstLine(primary)}</span>}
      </>
    ),
    detail: primary || out ? detail : null,
    // Raciocinio e notas ja aparecem abertos; comandos/outputs ficam colapsados.
    defaultOpen: markdownTool,
  };
}

function eventRow(ev: TranscriptEvent, output?: string): Row {
  switch (ev.kind) {
    case "tool_call":
      return toolRow(ev, output);
    case "message":
      return {
        icon: MessageSquare,
        color: "text-ink",
        summary: <span className="truncate text-ink">{firstLine(ev.text ?? "", 110)}</span>,
        detail: <Markdown text={ev.text ?? ""} />,
      };
    case "analyst":
      return {
        icon: MessageSquare,
        color: "text-gold",
        summary: (
          <>
            <span className="font-semibold text-gold">analista</span>
            <span className="truncate text-ink"> · {firstLine(ev.text ?? "", 110)}</span>
          </>
        ),
        detail: null,
      };
    case "agent_spawn":
      return {
        icon: Bot,
        color: "text-cyan-400",
        summary: (
          <span className="truncate text-ink-muted">
            despachou <span className="text-ink">{ev.role}</span>: {firstLine(ev.task ?? "", 90)}
          </span>
        ),
        detail: ev.task ? <p className="text-[12.5px] text-ink-muted">{ev.task}</p> : null,
      };
    case "standby":
      return {
        icon: Pause,
        color: "text-gold",
        summary: (
          <span className="text-gold/90">
            em standby · {ev.reason ?? "aguardando"} (sandbox de pé, mande o próximo passo)
          </span>
        ),
        detail: null,
      };
    case "scan_start":
      return {
        icon: Target,
        color: "text-cyan",
        summary: (
          <span className="text-ink-muted">
            scan iniciado · alvo <span className="font-mono text-ink">{ev.target}</span> · modo {ev.mode}
          </span>
        ),
        detail: null,
      };
    case "scan_end":
      return {
        icon: ev.status === "completed" ? CircleCheck : AlertTriangle,
        color: ev.status === "completed" ? "text-ok" : "text-sev-high",
        summary: (
          <span className={ev.status === "completed" ? "text-ok" : "text-sev-high"}>
            scan {ev.status} · {ev.turns} turnos · {ev.findings} finding(s)
          </span>
        ),
        detail: null,
      };
    case "hitl_interrupt":
      return {
        icon: AlertTriangle,
        color: "text-gold",
        summary: (
          <span className="font-semibold text-gold">
            aprovacao necessaria · {firstLine(ev.risk ?? "acao de alto impacto", 90)}
          </span>
        ),
        detail: (
          <div className="space-y-2 rounded-md border border-gold/40 bg-gold/5 p-3">
            <p className="text-[12px] text-gold/90">{ev.risk ?? "acao de alto impacto"}</p>
            {ev.command && <OutputBlock text={ev.command} tone="cmd" />}
            <p className="text-[11px] text-ink-muted">
              Responda no chat abaixo: <span className="font-mono text-ok">aprovar</span> para
              liberar (ou <span className="font-mono">aprovar: comando editado</span>), ou{" "}
              <span className="font-mono text-sev-high">rejeitar</span> para recusar.
            </p>
          </div>
        ),
      };
    case "ask_operator":
      return {
        icon: MessageSquare,
        color: "text-gold",
        summary: (
          <span className="text-gold">
            o agente pergunta · {firstLine(ev.question ?? "", 100)}
          </span>
        ),
        detail: ev.question ? <Markdown text={ev.question} /> : null,
      };
    case "agent_fail":
      return {
        icon: AlertTriangle,
        color: "text-sev-critical",
        summary: (
          <span className="text-sev-critical">
            agente falhou{ev.role ? ` (${ev.role})` : ""} · {firstLine(ev.summary ?? ev.reason ?? "", 100)}
          </span>
        ),
        detail: ev.summary || ev.reason ? <OutputBlock text={ev.summary ?? ev.reason ?? ""} tone="error" /> : null,
      };
    case "skill_coverage":
      return {
        icon: Wrench,
        color: "text-ink-faint",
        summary: (
          <span className="text-ink-muted">
            cobertura de skills · {(ev.skills ?? []).length} skill(s)
          </span>
        ),
        detail: (ev.skills ?? []).length ? (
          <p className="text-[12px] text-ink-muted">{(ev.skills ?? []).join(", ")}</p>
        ) : null,
      };
    case "source_loaded":
      return {
        icon: Target,
        color: "text-cyan",
        summary: <span className="text-ink-muted">codigo-fonte carregado (whitebox)</span>,
        detail: null,
      };
    case "phase_changed":
      return {
        icon: Target,
        color: "text-gold",
        summary: (
          <span className="font-semibold text-gold">fase: {ev.phase ?? "?"}</span>
        ),
        detail: null,
      };
    case "finish":
      return { icon: Flag, color: "text-ok", summary: <span className="text-ok">encerrou turno</span>, detail: null };
    case "stopped":
      return { icon: Square, color: "text-sev-medium", summary: <span>{ev.reason ?? "parado"}</span>, detail: null };
    case "refused":
    case "error":
      return {
        icon: AlertTriangle,
        color: "text-sev-critical",
        summary: <span className="text-sev-critical">{firstLine(ev.reason ?? "erro", 120)}</span>,
        detail: ev.reason ? <OutputBlock text={ev.reason} tone="error" /> : null,
      };
    default:
      return { icon: Wrench, color: "text-ink-faint", summary: <span>{ev.kind}</span>, detail: null };
  }
}

function RowView({ row }: { row: Row }) {
  const [open, setOpen] = useState(row.defaultOpen ?? false);
  const IconC = row.icon;
  const expandable = row.detail !== null;
  return (
    <div className="border-b border-line/40 last:border-0">
      <button
        type="button"
        onClick={() => expandable && setOpen(!open)}
        aria-expanded={expandable ? open : undefined}
        className={`flex w-full items-center gap-1.5 py-1 text-left text-[12px] ${
          expandable ? "cursor-pointer hover:bg-surface/40" : "cursor-default"
        }`}
      >
        <ChevronRight
          className={`h-3 w-3 shrink-0 text-ink-faint transition-transform ${
            expandable ? "" : "opacity-0"
          } ${open ? "rotate-90" : ""}`}
        />
        <IconC className={`h-3.5 w-3.5 shrink-0 ${row.color}`} />
        <span className="flex min-w-0 flex-1 items-center gap-1 truncate">{row.summary}</span>
      </button>
      {open && expandable && <div className="min-w-0 pb-2 pl-6 pr-1">{row.detail}</div>}
    </div>
  );
}

/* ---------------- agrupamento por agente (orchestrator + workers) ---------------- */

function agentMeta(name: string): { icon: Icon; color: string; label: string } {
  if (name === "orchestrator") return { icon: Target, color: "text-gold", label: "Orchestrator" };
  const role = name.split("-")[0];
  if (role === "recon") return { icon: Crosshair, color: "text-cyan-400", label: name };
  if (role === "exploit") return { icon: ShieldHalf, color: "text-sev-high", label: name };
  if (role === "post_exploit") return { icon: ShieldHalf, color: "text-purple-400", label: name };
  return { icon: Bot, color: "text-cyan-400", label: name };
}

//: Teto de linhas renderizadas por grupo de agente (O-009: evita o DOM engasgar).
const MAX_ROWS = 300;

function groupStatus(events: TranscriptEvent[], live: boolean): "running" | "done" | "failed" {
  if (events.some((e) => e.kind === "agent_fail")) return "failed";
  const finished = events.some(
    (e) =>
      e.kind === "scan_end" ||
      (e.kind === "tool_call" && (e.tool === "agent_finish" || e.tool === "finish")),
  );
  if (finished) return "done";
  return live ? "running" : "done";
}

function AgentGroup({
  name,
  events,
  live,
}: {
  name: string;
  events: TranscriptEvent[];
  live: boolean;
}) {
  const [open, setOpen] = useState(true);
  const meta = agentMeta(name);
  const IconC = meta.icon;
  const status = groupStatus(events, live);

  // Pareia tool_call + tool_output seguinte (mesmo tool) em uma linha.
  const rows: Row[] = [];
  for (let i = 0; i < events.length; i++) {
    const e = events[i];
    if (e.kind === "tool_output") continue; // consumido pelo call
    if (e.kind === "llm_usage") continue; // telemetria vai pro strip, nao polui o console
    // Bookkeeping do grafo/coordenacao (add_tarefa, add_asset, create_agent, wait...):
    // o resultado ja aparece no GRAFO e nas DESCOBERTAS. No console so poluia.
    if (e.kind === "tool_call" && (e.tool === "graph_tools" || e.tool === "agents_graph")) continue;
    // A CONVERSA (fala dos agentes, do analista e o mural do time) pertence a Sala
    // dos agentes, nao ao console. O console e so comando e execucao bruta; o
    // entendimento/dialogo fica na Sala (AgentChat), sem duplicar.
    if (e.kind === "message" || e.kind === "analyst") continue;
    // Raciocinio (thinking) tambem e entendimento, nao comando: vai pra Sala dos agentes.
    if (e.kind === "tool_call" && e.tool === "thinking") continue;
    let output: string | undefined;
    if (e.kind === "tool_call") {
      const nxt = events[i + 1];
      if (nxt && nxt.kind === "tool_output" && nxt.tool === e.tool) output = nxt.output;
    }
    rows.push(eventRow(e, output));
  }

  // O-009: nao renderiza milhares de linhas (o DOM engasga). Mostra as ultimas
  // MAX_ROWS; o historico completo fica no transcript/relatorio.
  const hidden = Math.max(0, rows.length - MAX_ROWS);
  const shownRows = hidden > 0 ? rows.slice(-MAX_ROWS) : rows;

  return (
    <div className="rounded-lg border border-line bg-surface/30">
      <button
        type="button"
        onClick={() => setOpen(!open)}
        aria-expanded={open}
        className="flex w-full items-center gap-2 px-3 py-2 text-left hover:bg-surface/40"
      >
        <ChevronRight className={`h-3.5 w-3.5 shrink-0 text-ink-faint transition-transform ${open ? "rotate-90" : ""}`} />
        <IconC className={`h-4 w-4 shrink-0 ${meta.color}`} />
        <span className={`text-sm font-semibold ${meta.color}`}>{meta.label}</span>
        {status === "failed" ? (
          <AlertTriangle className="h-3.5 w-3.5 shrink-0 text-sev-high" aria-label="falhou" />
        ) : status === "done" ? (
          <CircleCheck className="h-3.5 w-3.5 shrink-0 text-ok" aria-label="concluido" />
        ) : (
          <span
            className="h-2 w-2 shrink-0 rounded-full bg-ok animate-pulse-soft"
            aria-label="rodando"
          />
        )}
        <span className="text-[11px] text-ink-faint">· {rows.length} eventos</span>
      </button>
      {open && (
        <div className="min-w-0 px-3 pb-1">
          {hidden > 0 && (
            <p className="px-1 py-1 text-[10px] text-ink-faint">
              {hidden} evento(s) anterior(es) ocultos (historico completo no relatorio)
            </p>
          )}
          {shownRows.map((r, i) => (
            <RowView key={hidden + i} row={r} />
          ))}
        </div>
      )}
    </div>
  );
}

function buildTree(events: TranscriptEvent[]): { name: string; events: TranscriptEvent[] }[] {
  const order: string[] = [];
  const groups = new Map<string, TranscriptEvent[]>();
  for (const e of events) {
    // eventos de sessao (scan_start/scan_end) ficam sob "orchestrator" para contexto
    const name = e.agent === "system" ? "orchestrator" : (e.agent ?? "orchestrator");
    if (!groups.has(name)) {
      groups.set(name, []);
      order.push(name);
    }
    groups.get(name)!.push(e);
  }
  // orchestrator primeiro, depois a ordem de aparicao
  order.sort((a, b) => (a === "orchestrator" ? -1 : b === "orchestrator" ? 1 : 0));
  return order.map((name) => ({ name, events: groups.get(name)! }));
}

export function AgentConsole({
  scanId,
  live,
  events,
  stale = false,
  filterAgent = null,
  onClearFilter,
}: {
  scanId: string;
  live: boolean;
  events: TranscriptEvent[];
  stale?: boolean;
  filterAgent?: string | null;
  onClearFilter?: () => void;
}) {
  const [draft, setDraft] = useState("");
  const [target, setTarget] = useState("master");
  const [notice, setNotice] = useState<string | null>(null);
  const [following, setFollowing] = useState(true);
  const scrollRef = useRef<HTMLDivElement>(null);
  const pinnedRef = useRef(true);

  // Auto-scroll: enquanto o operador esta no fim (seguindo), acompanha o output novo.
  useEffect(() => {
    const el = scrollRef.current;
    if (el && pinnedRef.current) el.scrollTop = el.scrollHeight;
  }, [events]);

  function onScroll() {
    const el = scrollRef.current;
    if (!el) return;
    // Se rolou pra cima, para de seguir (e mostra o botao); se voltou ao fim, segue.
    const atBottom = el.scrollHeight - el.scrollTop - el.clientHeight < 80;
    pinnedRef.current = atBottom;
    setFollowing(atBottom);
  }

  function resumeFollow() {
    const el = scrollRef.current;
    pinnedRef.current = true;
    setFollowing(true);
    if (el) el.scrollTop = el.scrollHeight;
  }

  // Ao clicar num agente no grafo, mira a mensagem nele por padrao.
  useEffect(() => {
    if (filterAgent && filterAgent !== "orchestrator") setTarget(filterAgent);
  }, [filterAgent]);

  async function send(event: FormEvent) {
    event.preventDefault();
    const text = draft.trim();
    if (!text) return;
    setDraft("");
    try {
      await api.sendMessage(scanId, text, target);
    } catch (err) {
      setNotice(err instanceof ApiError ? err.message : "falha ao enviar");
    }
  }

  const tree = buildTree(events);
  const shown = filterAgent ? tree.filter((g) => g.name === filterAgent) : tree;
  // Destinos possiveis: master + agentes vistos no console (exceto o proprio master).
  const workerNames = tree
    .map((g) => g.name)
    .filter((n) => n !== "orchestrator" && n !== "system" && n !== "operator");

  return (
    <section className="panel flex min-w-0 flex-col overflow-hidden p-0">
      <header className="flex items-center justify-between border-b border-line px-4 py-2.5">
        <div className="flex items-center gap-2">
          <Terminal className="h-4 w-4 text-gold" />
          <h3 className="label">Console dos agentes</h3>
          {stale && (
            <span className="text-[10px] text-sev-high" title="falha ao atualizar; tentando de novo">
              reconectando
            </span>
          )}
          <span className={`h-1.5 w-1.5 rounded-full ${live ? "bg-ok animate-pulse-soft" : "bg-ink-faint"}`} />
          <span className="chip font-mono text-[10px]">{events.length} eventos</span>
        </div>
        <div className="flex items-center gap-2">
          {filterAgent && (
            <button
              onClick={() => onClearFilter?.()}
              className="chip border-gold/40 text-[10px] text-gold hover:bg-gold/10"
              title="Mostrar todos os agentes"
            >
              filtrando: {filterAgent} · limpar
            </button>
          )}
          {live && <span className="chip border-gold/30 text-[10px] text-gold/80">sessão viva</span>}
        </div>
      </header>

      <div className="relative min-w-0">
      <div
        ref={scrollRef}
        onScroll={onScroll}
        className="h-[44vh] min-h-[300px] min-w-0 space-y-2 overflow-y-auto bg-base/50 px-3 py-3"
        role="log"
        aria-live={live ? "polite" : "off"}
      >
        {events.length === 0 ? (
          <p className="pt-2 font-mono text-[12px] text-ink-faint">
            {live ? "Aguardando os agentes..." : "Sem eventos registrados neste run."}
          </p>
        ) : shown.length === 0 ? (
          <p className="pt-2 font-mono text-[12px] text-ink-faint">
            Nenhum evento de {filterAgent} ainda.
          </p>
        ) : (
          shown.map((g) => <AgentGroup key={g.name} name={g.name} events={g.events} live={live} />)
        )}
      </div>
        {!following && (
          <button
            type="button"
            onClick={resumeFollow}
            className="absolute bottom-3 left-1/2 flex -translate-x-1/2 items-center gap-1 rounded-full border border-gold/40 bg-surface/95 px-3 py-1 text-[11px] font-medium text-gold shadow-panel backdrop-blur transition hover:bg-gold/10"
          >
            <ChevronRight className="h-3 w-3 rotate-90" /> seguir o output
          </button>
        )}
      </div>

      {notice && (
        <p className="border-t border-line bg-surface-raised px-4 py-1.5 text-[11px] text-ink-muted">
          {notice}
        </p>
      )}

      {live && (
        <form onSubmit={send} className="flex items-center gap-2 border-t border-line p-2.5">
          <select
            value={target}
            onChange={(e) => setTarget(e.target.value)}
            className="field w-auto shrink-0 text-xs"
            aria-label="Direcionar para"
            title="Direcionar ao vivo para"
          >
            <option value="master">Master</option>
            <option value="todos">Todos</option>
            {workerNames.map((n) => (
              <option key={n} value={n}>
                {n}
              </option>
            ))}
          </select>
          <input
            value={draft}
            onChange={(e) => setDraft(e.target.value)}
            placeholder={`Direcionar ${target === "master" ? "o master" : target === "todos" ? "todos os agentes" : target} ao vivo...`}
            className="field flex-1 text-xs"
            aria-label="Direcionar os agentes ao vivo"
          />
          <button type="submit" className="btn-primary px-3 py-1.5 text-xs" disabled={!draft.trim()}>
            Enviar
          </button>
        </form>
      )}
    </section>
  );
}
