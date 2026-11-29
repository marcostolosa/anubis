import { useEffect, useRef } from "react";
import { MessagesSquare } from "lucide-react";

import type { TranscriptEvent } from "../types";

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
  tone: "normal" | "ask" | "fail" | "done";
  text: string;
  ts: string;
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

/** Converte um evento do transcript num balao do chat (ou null para ignorar). */
function toBubble(ev: TranscriptEvent, i: number): Bubble | null {
  const base = { key: `${i}-${ev.kind}`, ts: ev.ts };
  const sender = senderLabel(ev);
  const color = senderColor(sender);
  const mk = (
    text: string,
    tone: Bubble["tone"] = "normal",
    side: Side = sender === "Operador" ? "right" : "left",
  ): Bubble => ({ ...base, system: false, side, sender, color, tone, text });

  switch (ev.kind) {
    case "message":
      return ev.text?.trim() ? mk(clip(ev.text)) : null;
    case "analyst":
      return ev.text?.trim() ? mk(clip(ev.text)) : null;
    case "agent_spawn":
      return mk(`despachou ${ev.role ?? "agente"}: ${clip(ev.task ?? "", 240)}`);
    case "ask_operator":
      return mk(`pergunta: ${clip(ev.question ?? "", 300)}`, "ask");
    case "hitl_interrupt":
      return mk(`pede aprovação: ${clip(ev.risk ?? "ação de alto impacto", 300)}`, "ask");
    case "agent_fail":
      return mk(`falhou: ${clip(ev.summary ?? ev.reason ?? "", 300)}`, "fail");
    case "tool_call":
      if (ev.tool === "agent_finish") {
        const s = parseSummary(ev.args);
        return mk(`concluiu${s ? `: ${clip(s, 300)}` : ""}`, "done");
      }
      return null; // comandos/ferramentas ficam no console
    case "scan_start":
      return { ...base, system: true, side: "left", sender: "", color, tone: "normal", text: `scan iniciado · ${ev.target ?? ""}` };
    case "scan_end":
      return { ...base, system: true, side: "left", sender: "", color, tone: "normal", text: `scan ${ev.status ?? "encerrado"}` };
    case "phase_changed":
      return { ...base, system: true, side: "left", sender: "", color, tone: "normal", text: `fase: ${ev.phase ?? "?"}` };
    case "standby":
      return { ...base, system: true, side: "left", sender: "", color, tone: "normal", text: `standby · ${ev.reason ?? "aguardando"}` };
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
            right ? "bg-gold/10 text-ink" : "bg-surface/60 text-ink-muted"
          }`}
        >
          <span className="whitespace-pre-wrap break-words">{b.text}</span>
          <span className="mt-0.5 block text-right text-[9px] text-ink-faint">{hhmm(b.ts)}</span>
        </div>
      </div>
    </div>
  );
}

export function AgentChat({ events, live }: { events: TranscriptEvent[]; live: boolean }) {
  const scrollRef = useRef<HTMLDivElement>(null);
  const pinnedRef = useRef(true);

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
          <span className={`h-1.5 w-1.5 rounded-full ${live ? "bg-cyan animate-pulse-soft" : "bg-ink-faint"}`} />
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
    </section>
  );
}
