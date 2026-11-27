import { type FormEvent, type ReactNode, useEffect, useRef, useState } from "react";
import {
  AlertTriangle,
  Bot,
  Brain,
  CircleCheck,
  Crosshair,
  Flag,
  MessageSquare,
  Play,
  Square,
  StickyNote,
  Terminal,
  Wrench,
} from "lucide-react";

import { api, ApiError } from "../api";
import type { TranscriptEvent } from "../types";

type Icon = typeof Terminal;

/** Metadado visual por família de tool (inspirado no viewer do Strix). */
const TOOL_META: Record<string, { icon: Icon; color: string; label: string }> = {
  shell: { icon: Terminal, color: "text-emerald-400", label: "Terminal" },
  thinking: { icon: Brain, color: "text-purple-400", label: "Raciocínio" },
  notes: { icon: StickyNote, color: "text-amber-400", label: "Nota" },
  graph_tools: { icon: Crosshair, color: "text-cyan-400", label: "Grafo" },
  agents_graph: { icon: Bot, color: "text-cyan-400", label: "Agentes" },
  load_skill: { icon: Wrench, color: "text-emerald-400", label: "Skill" },
  finish: { icon: Flag, color: "text-ok", label: "Conclusão" },
  agent_finish: { icon: Flag, color: "text-cyan-400", label: "Agente concluiu" },
};
const FALLBACK = { icon: Wrench, color: "text-ink-faint", label: "Ferramenta" };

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

/** Bloco de código/output mono, truncado em 8 linhas com "mostrar mais". */
function OutputBlock({ text, tone = "out" }: { text: string; tone?: "out" | "cmd" | "error" }) {
  const [open, setOpen] = useState(false);
  const lines = text.split("\n");
  const long = lines.length > 8;
  const shown = open || !long ? text : lines.slice(0, 8).join("\n");
  const color =
    tone === "cmd" ? "text-ink" : tone === "error" ? "text-sev-high" : "text-ink-muted";
  return (
    <div className="mt-1.5">
      <pre
        className={`overflow-x-auto whitespace-pre-wrap break-words rounded-md border border-line/60 bg-base/70 px-3 py-2 font-mono text-[12px] leading-relaxed ${color}`}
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

function ToolCardView({
  tool,
  agent,
  args,
  output,
}: {
  tool: string;
  agent?: string;
  args?: string;
  output?: string;
}) {
  const meta = TOOL_META[tool] ?? FALLBACK;
  const IconC = meta.icon;
  const parsed = parseArgs(args);
  let primary = "";
  if (tool === "shell") primary = String(parsed.command ?? parsed.cmd ?? "");
  else if (tool === "thinking") primary = String(parsed.thought ?? parsed.content ?? "");
  else if (tool === "notes") primary = String(parsed.note ?? parsed.content ?? "");
  else if (parsed.__raw) primary = String(parsed.__raw);
  else if (args) primary = JSON.stringify(parsed, null, 0);
  const out = output ? cleanOutput(output) : "";

  return (
    <div className="rounded-lg border border-line bg-surface/40 px-3.5 py-2.5">
      <div className="flex items-center gap-2">
        <IconC className={`h-3.5 w-3.5 shrink-0 ${meta.color}`} />
        <span className={`text-[12px] font-semibold ${meta.color}`}>{meta.label}</span>
        {agent && agent !== "system" && (
          <span className="truncate text-[11px] text-ink-faint">· {agent}</span>
        )}
      </div>
      {primary &&
        (tool === "thinking" ? (
          <p className="mt-1.5 whitespace-pre-wrap text-[12.5px] italic leading-relaxed text-ink-muted">
            {primary}
          </p>
        ) : (
          <OutputBlock text={primary} tone="cmd" />
        ))}
      {out && tool !== "thinking" && <OutputBlock text={out} />}
    </div>
  );
}

function MessageLine({ agent, text }: { agent?: string; text: string }) {
  return (
    <div className="flex gap-2 px-1 py-0.5">
      <MessageSquare className="mt-0.5 h-3.5 w-3.5 shrink-0 text-ink-faint" />
      <p className="whitespace-pre-wrap text-[12.5px] leading-relaxed text-ink">
        {agent && agent !== "system" && <span className="text-cyan/70">{agent}: </span>}
        {text}
      </p>
    </div>
  );
}

function AnalystLine({ text }: { text: string }) {
  return (
    <div className="flex gap-2 rounded-md border border-gold/25 bg-gold/5 px-3 py-1.5">
      <MessageSquare className="mt-0.5 h-3.5 w-3.5 shrink-0 text-gold" />
      <p className="whitespace-pre-wrap text-[12.5px] leading-relaxed text-ink">
        <span className="font-semibold text-gold">analista: </span>
        {text}
      </p>
    </div>
  );
}

function SystemLine({ ev }: { ev: TranscriptEvent }) {
  let icon: Icon = Play;
  let color = "text-ink-muted";
  let body: ReactNode = ev.kind;
  if (ev.kind === "scan_start") {
    icon = Crosshair;
    color = "text-cyan";
    body = (
      <>
        scan iniciado · alvo <span className="font-mono text-ink">{ev.target}</span> · modo {ev.mode}
      </>
    );
  } else if (ev.kind === "scan_end") {
    icon = ev.status === "completed" ? CircleCheck : AlertTriangle;
    color = ev.status === "completed" ? "text-ok" : "text-sev-high";
    body = (
      <>
        scan {ev.status} · {ev.turns} turnos · {ev.findings} finding(s)
        {ev.reason ? ` · ${ev.reason}` : ""}
      </>
    );
  } else if (ev.kind === "agent_spawn") {
    icon = Bot;
    color = "text-cyan";
    body = (
      <>
        <span className="font-semibold">{ev.agent}</span>{" "}
        <span className="text-ink-faint">[{ev.role}]</span> despachado: {ev.task}
      </>
    );
  } else if (ev.kind === "finish") {
    icon = Flag;
    color = "text-ok";
    body = <>{ev.agent} encerrou</>;
  } else if (ev.kind === "stopped") {
    icon = Square;
    color = "text-sev-medium";
    body = <>{ev.reason ?? "parada solicitada"}</>;
  } else if (ev.kind === "refused" || ev.kind === "error") {
    icon = AlertTriangle;
    color = "text-sev-critical";
    body = <>{ev.reason}</>;
  }
  const IconC = icon;
  return (
    <div className={`flex items-center gap-2 px-1 py-0.5 text-[12px] ${color}`}>
      <IconC className="h-3.5 w-3.5 shrink-0" />
      <span className="min-w-0">{body}</span>
    </div>
  );
}

function renderItems(events: TranscriptEvent[]): ReactNode[] {
  const items: ReactNode[] = [];
  for (let i = 0; i < events.length; i++) {
    const e = events[i];
    if (e.kind === "tool_call") {
      const next = events[i + 1];
      let output: string | undefined;
      if (next && next.kind === "tool_output" && next.tool === e.tool) {
        output = next.output;
        i++;
      }
      items.push(
        <ToolCardView key={i} tool={e.tool ?? ""} agent={e.agent} args={e.args} output={output} />,
      );
    } else if (e.kind === "tool_output") {
      items.push(<ToolCardView key={i} tool={e.tool ?? ""} agent={e.agent} output={e.output} />);
    } else if (e.kind === "message") {
      items.push(<MessageLine key={i} agent={e.agent} text={e.text ?? ""} />);
    } else if (e.kind === "analyst") {
      items.push(<AnalystLine key={i} text={e.text ?? ""} />);
    } else {
      items.push(<SystemLine key={i} ev={e} />);
    }
  }
  return items;
}

export function AgentConsole({ scanId, live }: { scanId: string; live: boolean }) {
  const [events, setEvents] = useState<TranscriptEvent[]>([]);
  const [draft, setDraft] = useState("");
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const cursorRef = useRef(0);
  const scrollRef = useRef<HTMLDivElement>(null);
  const pinnedRef = useRef(true);

  useEffect(() => {
    let active = true;
    let timer = 0;
    async function tick() {
      try {
        const { events: fresh, cursor } = await api.getTranscript(scanId, cursorRef.current);
        if (!active) return;
        if (fresh.length) {
          cursorRef.current = cursor;
          setEvents((prev) => [...prev, ...fresh]);
        }
      } catch {
        /* silencioso: o console nao deve derrubar a pagina */
      }
      if (active && live) timer = window.setTimeout(tick, 1200);
    }
    void tick();
    return () => {
      active = false;
      window.clearTimeout(timer);
    };
  }, [scanId, live]);

  useEffect(() => {
    const el = scrollRef.current;
    if (el && pinnedRef.current) el.scrollTop = el.scrollHeight;
  }, [events]);

  function onScroll() {
    const el = scrollRef.current;
    if (!el) return;
    pinnedRef.current = el.scrollHeight - el.scrollTop - el.clientHeight < 60;
  }

  async function interrupt() {
    setBusy(true);
    try {
      await api.interruptScan(scanId);
      setNotice("Parada solicitada - o agente encerra no proximo turno.");
    } catch (err) {
      setNotice(err instanceof ApiError ? err.message : "falha ao interromper");
    } finally {
      setBusy(false);
    }
  }

  async function send(event: FormEvent) {
    event.preventDefault();
    const text = draft.trim();
    if (!text) return;
    setDraft("");
    try {
      await api.sendMessage(scanId, text);
    } catch (err) {
      setNotice(err instanceof ApiError ? err.message : "falha ao enviar");
    }
  }

  return (
    <section className="panel flex flex-col overflow-hidden p-0">
      <header className="flex items-center justify-between border-b border-line px-4 py-2.5">
        <div className="flex items-center gap-2">
          <Terminal className="h-4 w-4 text-gold" />
          <h3 className="label">Console dos agentes</h3>
          <span
            className={`h-1.5 w-1.5 rounded-full ${live ? "bg-cyan animate-pulse-soft" : "bg-ink-faint"}`}
          />
          <span className="chip font-mono text-[10px]">{events.length} eventos</span>
        </div>
        {live && (
          <button
            onClick={interrupt}
            disabled={busy}
            className="flex items-center gap-1.5 btn-quiet px-2.5 py-1 text-xs text-sev-high"
          >
            <Square className="h-3 w-3" />
            {busy ? "..." : "Interromper"}
          </button>
        )}
      </header>

      <div
        ref={scrollRef}
        onScroll={onScroll}
        className="h-[44vh] min-h-[300px] space-y-1.5 overflow-y-auto bg-base/50 px-4 py-3"
        role="log"
        aria-live={live ? "polite" : "off"}
      >
        {events.length === 0 ? (
          <p className="pt-2 font-mono text-[12px] text-ink-faint">
            {live ? "Aguardando os agentes..." : "Sem eventos registrados neste run."}
          </p>
        ) : (
          renderItems(events)
        )}
      </div>

      {notice && (
        <p className="border-t border-line bg-surface-raised px-4 py-1.5 text-[11px] text-ink-muted">
          {notice}
        </p>
      )}

      {live && (
        <form onSubmit={send} className="flex items-center gap-2 border-t border-line p-2.5">
          <input
            value={draft}
            onChange={(e) => setDraft(e.target.value)}
            placeholder="Fale com os agentes (ex.: foque na porta 8080)..."
            className="field flex-1 text-xs"
            aria-label="Mensagem para os agentes"
          />
          <button type="submit" className="btn-primary px-3 py-1.5 text-xs" disabled={!draft.trim()}>
            Enviar
          </button>
        </form>
      )}
    </section>
  );
}
