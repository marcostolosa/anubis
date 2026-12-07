import { type FormEvent, useEffect, useMemo, useRef, useState } from "react";
import { MessagesSquare } from "lucide-react";

import { api, ApiError } from "../api";
import type { TranscriptEvent } from "../types";
import { Markdown } from "./Markdown";

/**
 * Sala dos agentes: o fluxo de COORDENACAO entre os agentes como um chat (baloes
 * por remetente, estilo mensageria). Mostra quem despachou quem, perguntas ao
 * operador, pedidos de aprovacao, conclusoes e as falas dos agentes - a "conversa"
 * do run. Os comandos e a saida bruta ficam no console; aqui e so o entendimento.
 */

type Side = "left" | "right";

interface Bubble {
  key: string;
  system: boolean;
  side: Side;
  sender: string;
  color: string;
  tone: "normal" | "ask" | "fail" | "done" | "think";
  text: string;
  ts: string;
  md: boolean; // renderiza o corpo como Markdown (falas dos agentes/operador)
}

/** Mensagem do mural do time ([time] ...): descobre QUEM falou pelo proprio texto. */
function teamFrom(text: string): { author: string; body: string } {
  const body = text.replace(/^\[time\]\s*/, "").trim();
  const m = body.match(/\bpor\s+([\w.-]+)\s*:/i) ?? body.match(/\bagente\s+([\w.-]+)\b/i);
  return { author: m ? m[1] : "time", body };
}

function senderLabel(ev: TranscriptEvent): string {
  if (ev.kind === "analyst") return "Operador";
  const a = ev.agent || "orchestrator";
  if (a === "orchestrator" || a === "system") return "Master";
  return a;
}

function senderColor(sender: string): string {
  if (sender === "Operador") return "#e7b84f";
  if (sender === "Master") return "#e7b84f";
  const role = sender.split("-")[0];
  if (role === "recon") return "#38bdf8";
  if (role === "exploit") return "#f0476a";
  if (role === "post_exploit" || role === "post") return "#a78bfa";
  if (role === "planner" || role === "planejador") return "#34d399";
  if (role === "researcher" || role === "pesquisador") return "#22d3ee";
  return "#38bdf8";
}

function clip(text: string, max = 600): string {
  const t = text.trim();
  return t.length > max ? t.slice(0, max - 1) + "…" : t;
}

function parseSummary(args?: string): string {
  if (!args) return "";
  try {
    const v = JSON.parse(args) as Record<string, unknown>;
    return String(v.summary ?? v.outcome ?? "");
  } catch {
    return "";
  }
}

function parseThought(args?: string): string {
  if (!args) return "";
  try {
    const v = JSON.parse(args) as Record<string, unknown>;
    return String(v.thought ?? v.content ?? "");
  } catch {
    return "";
  }
}

/** Converte um evento do transcript num balao do chat (ou null para ignorar). */
function toBubble(ev: TranscriptEvent, i: number): Bubble | null {
  const base = { key: `${i}-${ev.kind}`, ts: ev.ts };
  const sender = senderLabel(ev);
  const color = senderColor(sender);
  const mk = (
    text: string,
    tone: Bubble["tone"] = "normal",
    md = false,
    side: Side = sender === "Operador" ? "right" : "left",
  ): Bubble => ({ ...base, system: false, side, sender, color, tone, md, text });
  const sys = (text: string): Bubble => ({
    ...base,
    system: true,
    side: "left",
    sender: "",
    color,
    tone: "normal",
    md: false,
    text,
  });

  switch (ev.kind) {
    // Fala de um agente ou do operador. Mensagem do mural ([time] ...) NAO e do
    // operador: e do agente que a gerou - mostra por quem falou, nao como Operador.
    case "message":
    case "analyst": {
      const raw = ev.text?.trim();
      if (!raw) return null;
      if (raw.startsWith("[time]")) {
        const { author, body } = teamFrom(raw);
        return {
          ...base,
          system: false,
          side: "left",
          sender: author,
          color: senderColor(author),
          tone: "normal",
          md: false,
          text: clip(body),
        };
      }
      return mk(clip(raw), "normal", true); // fala real -> Markdown
    }
    case "agent_spawn":
      return mk(`despachou ${ev.role ?? "agente"}: ${clip(ev.task ?? "", 240)}`);
    case "ask_operator":
      return mk(`pergunta: ${clip(ev.question ?? "", 300)}`, "ask", true);
    case "hitl_interrupt":
      return mk(`pede aprovação: ${clip(ev.risk ?? "ação de alto impacto", 300)}`, "ask");
    case "agent_fail":
      return mk(`falhou: ${clip(ev.summary ?? ev.reason ?? "", 300)}`, "fail");
    case "tool_call":
      if (ev.tool === "thinking") {
        // Raciocinio do agente: entra como fala (balao de "raciocinio") na Sala.
        const t = parseThought(ev.args);
        return t ? mk(clip(t), "think", true) : null;
      }
      if (ev.tool === "agent_finish") {
        const s = parseSummary(ev.args);
        return mk(`concluiu${s ? `: ${clip(s, 300)}` : ""}`, "done", !!s);
      }
      return null; // comandos/ferramentas ficam no console
    case "scan_start":
      return sys(`scan iniciado · ${ev.target ?? ""}`);
    case "scan_end":
      return sys(`scan ${ev.status ?? "encerrado"}`);
    case "phase_changed":
      return sys(`fase: ${ev.phase ?? "?"}`);
    case "standby":
      return sys(`standby · ${ev.reason ?? "aguardando"}`);
    default:
      return null;
  }
}

function hhmm(ts: string): string {
  const d = new Date(ts);
  return Number.isNaN(d.getTime()) ? "" : d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
}

const TONE_RING: Record<Bubble["tone"], string> = {
  normal: "border-line",
  ask: "border-gold/50",
  fail: "border-sev-critical/50",
  done: "border-ok/40",
  think: "border-dashed border-line/50",
};

function BubbleView({ b, sameAsPrev }: { b: Bubble; sameAsPrev: boolean }) {
  if (b.system) {
    return (
      <div className="my-1 flex justify-center">
        <span className="chip text-[10px] text-ink-faint">{b.text}</span>
      </div>
    );
  }
  const right = b.side === "right";
  return (
    <div className={`flex ${right ? "justify-end" : "justify-start"}`}>
      <div className={`max-w-[85%] ${right ? "items-end" : "items-start"} flex flex-col`}>
        {!sameAsPrev && (
          <span className="mb-0.5 flex items-center gap-1.5 px-1 text-[10px] font-semibold" style={{ color: b.color }}>
            <span className="h-1.5 w-1.5 rounded-full" style={{ backgroundColor: b.color }} />
            {b.sender}
          </span>
        )}
        <div
          className={`rounded-lg border px-2.5 py-1.5 text-[12px] leading-snug ${TONE_RING[b.tone]} ${
            b.tone === "think"
              ? "bg-surface/25 italic text-ink-faint"
              : right
                ? "bg-gold/10 text-ink"
                : "bg-surface/60 text-ink-muted"
          }`}
        >
          {b.md ? (
            <div className="min-w-0 break-words [&_*]:text-[12px] [&_p]:my-0.5 [&_pre]:my-1 [&_ul]:my-0.5 [&_ol]:my-0.5">
              <Markdown text={b.text} />
            </div>
          ) : (
            <span className="whitespace-pre-wrap break-words">{b.text}</span>
          )}
          <span className="mt-0.5 block text-right text-[9px] text-ink-faint">{hhmm(b.ts)}</span>
        </div>
      </div>
    </div>
  );
}

export function AgentChat({
  events,
  live,
  scanId,
  filterAgent = null,
}: {
  events: TranscriptEvent[];
  live: boolean;
  scanId: string;
  filterAgent?: string | null;
}) {
  const scrollRef = useRef<HTMLDivElement>(null);
  const pinnedRef = useRef(true);
  const [draft, setDraft] = useState("");
  const [target, setTarget] = useState("master");
  const [notice, setNotice] = useState<string | null>(null);

  // Destinos possiveis: master + agentes vistos na conversa (fala com quem quiser).
  const workerNames = useMemo(() => {
    const seen = new Set<string>();
    for (const ev of events) {
      const a = ev.agent;
      if (a && a !== "orchestrator" && a !== "system" && a !== "operator") seen.add(a);
    }
    return [...seen];
  }, [events]);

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

  const bubbles: Bubble[] = [];
  for (let i = 0; i < events.length; i++) {
    const b = toBubble(events[i], i);
    if (b) bubbles.push(b);
  }

  useEffect(() => {
    const el = scrollRef.current;
    if (el && pinnedRef.current) el.scrollTop = el.scrollHeight;
  }, [bubbles.length]);

  function onScroll() {
    const el = scrollRef.current;
    if (!el) return;
    pinnedRef.current = el.scrollHeight - el.scrollTop - el.clientHeight < 60;
  }

  return (
    <section className="panel flex min-w-0 flex-col overflow-hidden p-0">
      <header className="flex items-center justify-between border-b border-line px-4 py-2.5">
        <div className="flex items-center gap-2">
          <MessagesSquare className="h-4 w-4 text-gold" />
          <h3 className="label">Sala dos agentes</h3>
          <span className={`h-1.5 w-1.5 rounded-full ${live ? "bg-ok animate-pulse-soft" : "bg-ink-faint"}`} />
        </div>
        <span className="chip font-mono text-[10px]">{bubbles.length} msgs</span>
      </header>
      <div
        ref={scrollRef}
        onScroll={onScroll}
        className="h-[44vh] min-h-[300px] min-w-0 space-y-1.5 overflow-y-auto bg-base/50 px-3 py-3"
        role="log"
        aria-live={live ? "polite" : "off"}
      >
        {bubbles.length === 0 ? (
          <p className="pt-2 font-mono text-[12px] text-ink-faint">
            {live ? "Aguardando a conversa dos agentes..." : "Sem conversas neste run."}
          </p>
        ) : (
          bubbles.map((b, i) => (
            <BubbleView key={b.key} b={b} sameAsPrev={i > 0 && !bubbles[i - 1].system && bubbles[i - 1].sender === b.sender} />
          ))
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
