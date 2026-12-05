import { useCallback, useEffect, useMemo, useState, type ReactNode } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import {
  Check,
  ChevronDown,
  CircleCheck,
  CircleHelp,
  CircleSlash,
  Copy,
  MessageSquare,
  PauseCircle,
  RotateCw,
  Send,
  ShieldAlert,
  ThumbsDown,
  ThumbsUp,
} from "lucide-react";

import { api, ApiError } from "../api";
import { AgentChat } from "../components/AgentChat";
import { AgentConsole } from "../components/AgentConsole";
import { AgentGraph } from "../components/AgentGraph";
import { ArtifactsPanel } from "../components/ArtifactsPanel";
import { DiscoveriesPanel } from "../components/DiscoveriesPanel";
import { Markdown } from "../components/Markdown";
import { useTranscript } from "../hooks/useTranscript";
import { CoverageMeter, formatDate, StatusPill } from "../components/ui";
import {
  REPORT_FORMATS,
  type Finding,
  type GraphNode,
  type GraphView,
  type ScanRun,
  type Severity,
  type TranscriptEvent,
} from "../types";

const SEV_RANK: Record<Severity, number> = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };

function fmtTokens(n: number): string {
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(1)}M`;
  if (n >= 1_000) return `${(n / 1_000).toFixed(1)}k`;
  return String(n);
}

// Banner FIXO da pergunta do agente ao operador: enquanto nao respondida, o scan fica
// em STAND-BY (o master esta bloqueado em ask_operator). Resposta e texto livre.
function OperatorQuestionBanner({
  ev,
  onRespond,
}: {
  ev: TranscriptEvent;
  onRespond: (ev: TranscriptEvent, answer: string) => void;
}): ReactNode {
  const [answer, setAnswer] = useState("");
  const submit = () => {
    if (!answer.trim()) return;
    onRespond(ev, answer);
    setAnswer("");
  };
  return (
    <div className="rounded-lg border-2 border-gold/70 bg-gold/10 px-4 py-3 shadow-panel">
      <div className="flex items-center justify-between gap-3">
        <p className="label flex items-center gap-1.5 text-gold">
          <MessageSquare className="h-4 w-4" /> Decisão do operador · {ev.agent || "master"}
        </p>
        <span className="flex items-center gap-1.5 rounded-full bg-base/70 px-2.5 py-1 text-[11px] font-semibold text-gold">
          <PauseCircle className="h-3.5 w-3.5" /> teste em stand-by
        </span>
      </div>
      {ev.question && (
        <div className="mt-2 max-h-48 overflow-auto rounded-md border border-line bg-base/60 p-2.5 text-sm text-ink">
          <Markdown text={ev.question} />
        </div>
      )}
      <div className="mt-3 flex items-end gap-2">
        <textarea
          value={answer}
          onChange={(e) => setAnswer(e.target.value)}
          onKeyDown={(e) => {
            if ((e.metaKey || e.ctrlKey) && e.key === "Enter") {
              e.preventDefault();
              submit();
            }
          }}
          rows={2}
          placeholder="Sua decisão para o agente (Ctrl+Enter envia)…"
          className="min-w-0 flex-1 resize-y rounded-md border border-gold/40 bg-base/70 px-3 py-2 text-sm text-ink outline-none placeholder:text-ink-muted focus:border-gold"
        />
        <button
          type="button"
          onClick={submit}
          disabled={!answer.trim()}
          className="flex shrink-0 items-center gap-1.5 rounded-md bg-gold px-5 py-2.5 text-sm font-bold text-black transition hover:brightness-110 disabled:cursor-not-allowed disabled:opacity-40"
        >
          <Send className="h-4 w-4" /> Responder
        </button>
      </div>
    </div>
  );
}

// Kill-chain stepper (O-006): fase atual derivada dos papeis dos agentes no grafo.
const PHASES = ["recon", "exploit", "post-exploit", "triagem"] as const;
const ROLE_RANK: Record<string, number> = {
  recon: 0,
  exploit: 1,
  post_exploit: 2,
  "post-exploit": 2,
  retester: 3,
  reporter: 3,
};

function KillChainStepper({ agents, live }: { agents: GraphNode[]; live: boolean }) {
  // So agentes que REALMENTE avancaram a fase contam: rodando ou concluidos. Um
  // agente que FALHOU (ex.: reporter que encerrou sem agent_finish) ou que ainda
  // esta pendente NAO empurra a kill chain - senao a tela mostra "triagem" sem o
  // objetivo ter sido atingido.
  const ACTIVE = new Set(["running", "done"]);
  const rank = agents.reduce(
    (mx, a) => (ACTIVE.has(a.status) ? Math.max(mx, ROLE_RANK[a.role ?? ""] ?? -1) : mx),
    -1,
  );
  return (
    <div className="mt-3 flex items-center gap-1.5 text-[11px]">
      <span className="label mr-1">Kill chain</span>
      {PHASES.map((p, i) => {
        const done = i < rank;
        const current = i === rank;
        return (
          <div key={p} className="flex items-center gap-1.5">
            <span
              className={`rounded-full px-2 py-0.5 font-medium capitalize ${
                current
                  ? "bg-gold/15 text-gold ring-1 ring-gold/40"
                  : done
                    ? "text-ok"
                    : "text-ink-faint"
              }`}
            >
              {current && live && (
                <span className="mr-1 inline-block h-1.5 w-1.5 rounded-full bg-gold animate-pulse-soft" />
              )}
              {p}
            </span>
            {i < PHASES.length - 1 && (
              <span className={done ? "text-ok" : "text-ink-faint"}>{"→"}</span>
            )}
          </div>
        );
      })}
    </div>
  );
}
const TERMINAL = new Set<ScanRun["status"]>(["completed", "failed", "refused"]);

const LEGEND: { label: string; color: string }[] = [
  { label: "Orchestrator", color: "#e7b84f" },
  { label: "Agente", color: "#38bdf8" },
  { label: "Alvo", color: "#c6d2de" },
  { label: "Finding", color: "#f0476a" },
];

function Legend() {
  return (
    <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5">
      {LEGEND.map((item) => (
        <span key={item.label} className="flex items-center gap-1.5 text-[11px] text-ink-muted">
          <span className="h-2 w-2 rounded-full" style={{ backgroundColor: item.color }} />
          {item.label}
        </span>
      ))}
    </div>
  );
}

// Estetica de viewer web moderno (dashboard, nao TUI): barra de severidade,
// titulo, pills de status + severidade/CVSS e abas Impacto/Reproducao.
const SEV_MODERN: Record<Severity, { label: string; bar: string; pill: string }> = {
  critical: { label: "Crítica", bar: "bg-sev-critical", pill: "bg-sev-critical/15 text-sev-critical" },
  high: { label: "Alta", bar: "bg-sev-high", pill: "bg-sev-high/15 text-sev-high" },
  medium: { label: "Média", bar: "bg-sev-medium", pill: "bg-sev-medium/15 text-sev-medium" },
  low: { label: "Baixa", bar: "bg-sev-low", pill: "bg-sev-low/15 text-sev-low" },
  info: { label: "Info", bar: "bg-ink-faint", pill: "bg-surface-raised text-ink-muted" },
};
// Status do finding como ICONE (nao poluir com texto em cada linha): check quando
// provado/reproduzivel, interrogacao quando ainda nao verificado, e "slash" p/ falso-
// positivo. O label vira title+aria-label (acessibilidade: icone nunca sem rotulo).
const STATUS_ICON: Record<string, { Icon: typeof CircleCheck; cls: string; label: string }> = {
  verified: { Icon: CircleCheck, cls: "text-ok", label: "Confirmado" },
  reproducible: { Icon: CircleCheck, cls: "text-ok", label: "Reproduzível" },
  unverified: { Icon: CircleHelp, cls: "text-ink-faint", label: "Não verificado" },
  false_positive: { Icon: CircleSlash, cls: "text-ink-faint", label: "Falso-positivo" },
};

function FindingTab({ active, onClick, children }: { active: boolean; onClick: () => void; children: ReactNode }) {
  return (
    <button
      type="button"
      onClick={onClick}
      className={`-mb-px border-b-2 px-2.5 py-1.5 text-[12px] font-medium transition ${
        active ? "border-gold text-ink" : "border-transparent text-ink-muted hover:text-ink"
      }`}
    >
      {children}
    </button>
  );
}

type FindTab = "impacto" | "poc" | "correcao";

function FindingCard({ finding }: { finding: Finding }) {
  const [open, setOpen] = useState(false);
  const [copied, setCopied] = useState(false);
  const sev = SEV_MODERN[finding.severity];
  const status = STATUS_ICON[finding.status] ?? { Icon: CircleHelp, cls: "text-ink-faint", label: finding.status };
  const tabs: Array<{ key: FindTab; label: string }> = [];
  if (finding.description) tabs.push({ key: "impacto", label: "Impacto" });
  if (finding.poc) tabs.push({ key: "poc", label: "Reprodução" });
  if (finding.recommendation) tabs.push({ key: "correcao", label: "Correção" });
  const [tab, setTab] = useState<FindTab>(tabs[0]?.key ?? "impacto");
  async function copyPoc() {
    try {
      await navigator.clipboard.writeText(finding.poc);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1100);
    } catch {
      /* clipboard indisponivel */
    }
  }
  const body = (
    <div className="max-w-[82ch] text-[13px] leading-relaxed text-ink-muted">
      {tab === "poc" ? (
        <div className="relative">
          <button
            type="button"
            onClick={copyPoc}
            title="copiar"
            className="absolute right-2 top-2 rounded border border-line bg-surface/80 p-1 text-ink-faint transition hover:text-ink"
          >
            {copied ? <Check className="h-3 w-3 text-ok" /> : <Copy className="h-3 w-3" />}
          </button>
          <pre className="overflow-x-auto rounded-md border border-line bg-base/70 p-3 font-mono text-[11.5px] leading-relaxed text-ink-muted">
            {finding.poc}
          </pre>
        </div>
      ) : (
        <Markdown text={tab === "correcao" ? finding.recommendation : finding.description} />
      )}
    </div>
  );
  return (
    <article className="relative overflow-hidden rounded-lg border border-line bg-surface shadow-panel">
      <span className={`absolute inset-y-0 left-0 w-1 ${sev.bar}`} aria-hidden />
      {/* Linha compacta (lista): sempre visivel, clica p/ expandir o detalhe. */}
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        className="flex w-full items-center gap-3 p-3 pl-5 text-left transition hover:bg-surface-raised/40"
      >
        <ChevronDown className={`h-4 w-4 shrink-0 text-ink-faint transition ${open ? "" : "-rotate-90"}`} />
        <h3 className="min-w-0 flex-1 truncate text-[14px] font-semibold text-ink">{finding.title}</h3>
        <span className="flex shrink-0 items-center gap-1.5">
          <span role="img" title={status.label} aria-label={status.label} className="flex shrink-0 items-center">
            <status.Icon className={`h-4 w-4 ${status.cls}`} aria-hidden />
          </span>
          <span className={`rounded-full px-2 py-0.5 text-[11px] font-semibold ${sev.pill}`}>
            {finding.cvss != null ? `${finding.cvss.toFixed(1)} ${sev.label}` : sev.label}
          </span>
        </span>
      </button>

      {open && (
        <div className="px-5 pb-4">
          <div className="mb-3 flex flex-wrap items-center gap-2 text-[11px] text-ink-faint">
            <code className="font-mono">{finding.id}</code>
            {finding.owasp && <span className="chip">{finding.owasp}</span>}
            {finding.cvss_vector && (
              <span className="chip font-mono" title="vetor CVSS">{finding.cvss_vector}</span>
            )}
            {finding.affected_components.map((c) => (
              <span key={c} className="chip font-mono text-cyan" title="alvo afetado">
                {c}
              </span>
            ))}
            {finding.evidence_ids.length > 0 && (
              <span className="chip text-ok" title="evidencia vinculada (flows do proxy)">
                {finding.evidence_ids.length} evidencia(s)
              </span>
            )}
          </div>
          {finding.references.length > 0 && (
            <ul className="mb-3 space-y-0.5 text-[11px]">
              {finding.references.map((r) => (
                <li key={r}>
                  <a href={r} target="_blank" rel="noreferrer" className="text-cyan hover:underline">
                    {r}
                  </a>
                </li>
              ))}
            </ul>
          )}
          {tabs.length > 0 ? (
            <>
              {tabs.length > 1 && (
                <div className="flex gap-1 border-b border-line">
                  {tabs.map((t) => (
                    <FindingTab key={t.key} active={tab === t.key} onClick={() => setTab(t.key)}>
                      {t.label}
                    </FindingTab>
                  ))}
                </div>
              )}
              <div className="pt-3">{body}</div>
            </>
          ) : (
            <p className="text-[12px] text-ink-faint">Sem detalhes registrados.</p>
          )}
        </div>
      )}
    </article>
  );
}

export function RunPage() {
  const { id = "" } = useParams();
  const navigate = useNavigate();
  const [resuming, setResuming] = useState(false);
  const [scan, setScan] = useState<ScanRun | null>(null);
  const [graph, setGraph] = useState<GraphView | null>(null);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [reconnecting, setReconnecting] = useState(false);
  const [sysBusy, setSysBusy] = useState(false);
  const [sysUrl, setSysUrl] = useState<string | null>(null);
  const [selectedAgent, setSelectedAgent] = useState<string | null>(null);
  const [graphExpanded, setGraphExpanded] = useState(false);
  // Aprovacoes HITL ja respondidas: persistidas por scan no localStorage para que
  // recarregar a pagina (ou sair e voltar) NAO ressuscite um banner ja tratado.
  const hitlStoreKey = `anubis:hitl:${id}`;
  const [respondedHitl, setRespondedHitl] = useState<Set<string>>(() => {
    try {
      const raw = localStorage.getItem(`anubis:hitl:${id}`);
      return new Set<string>(raw ? JSON.parse(raw) : []);
    } catch {
      return new Set<string>();
    }
  });
  // Transcript compartilhado pelo console e pela Sala dos agentes (um so polling).
  const liveForTranscript = scan ? !TERMINAL.has(scan.status) : true;
  const { events, stale } = useTranscript(id, liveForTranscript);

  // Aprovacao HITL: TODOS os pedidos pendentes, UM POR AGENTE. Para cada agente,
  // pega o ultimo hitl_interrupt que (a) nao foi respondido e (b) o agente ainda
  // nao seguiu depois (sem tool_call/message/finish posterior). Varios agentes
  // podem pausar ao mesmo tempo - cada um ganha seu proprio banner SIM/NAO.
  const pendingHitls = useMemo<TranscriptEvent[]>(() => {
    const lastByAgent = new Map<string, number>();
    for (let i = 0; i < events.length; i++) {
      if (events[i].kind === "hitl_interrupt") {
        lastByAgent.set(events[i].agent || "master", i);
      }
    }
    const out: TranscriptEvent[] = [];
    for (const [agent, idx] of lastByAgent) {
      const ev = events[idx];
      if (respondedHitl.has(ev.ts)) continue;
      let followed = false;
      for (let j = idx + 1; j < events.length; j++) {
        const e = events[j];
        if (e.agent === agent && (e.kind === "tool_call" || e.kind === "message" || e.kind === "finish")) {
          followed = true; // o agente ja seguiu (aprovado por outro meio): esconde
          break;
        }
      }
      if (!followed) out.push(ev);
    }
    return out.sort((a, b) => a.ts.localeCompare(b.ts));
  }, [events, respondedHitl]);

  const respondHitl = useCallback(
    (ev: TranscriptEvent, approve: boolean) => {
      setRespondedHitl((prev) => {
        const next = new Set(prev).add(ev.ts);
        try {
          localStorage.setItem(hitlStoreKey, JSON.stringify([...next]));
        } catch {
          /* localStorage indisponivel: estado so em memoria */
        }
        return next;
      });
      api.sendMessage(id, approve ? "aprovar" : "rejeitar", ev.agent || "master").catch(() => {});
    },
    [id, hitlStoreKey],
  );

  // Pergunta do agente ao operador (ask_operator): o master BLOQUEIA ate a resposta,
  // entao o scan fica em STAND-BY. Mesma logica dos HITL (ultimo por agente, nao
  // respondido e sem follow-up), mas a resposta e TEXTO LIVRE. Fica FIXA no topo.
  const pendingQuestions = useMemo<TranscriptEvent[]>(() => {
    const lastByAgent = new Map<string, number>();
    for (let i = 0; i < events.length; i++) {
      if (events[i].kind === "ask_operator") {
        lastByAgent.set(events[i].agent || "master", i);
      }
    }
    const out: TranscriptEvent[] = [];
    for (const [agent, idx] of lastByAgent) {
      const ev = events[idx];
      if (respondedHitl.has(ev.ts)) continue;
      let followed = false;
      for (let j = idx + 1; j < events.length; j++) {
        const e = events[j];
        if (
          e.agent === agent &&
          (e.kind === "tool_call" || e.kind === "message" || e.kind === "finish")
        ) {
          followed = true; // o agente ja seguiu (respondeu por outro meio): esconde
          break;
        }
      }
      if (!followed) out.push(ev);
    }
    return out.sort((a, b) => a.ts.localeCompare(b.ts));
  }, [events, respondedHitl]);

  const respondQuestion = useCallback(
    (ev: TranscriptEvent, answer: string) => {
      const text = answer.trim();
      if (!text) return;
      setRespondedHitl((prev) => {
        const next = new Set(prev).add(ev.ts);
        try {
          localStorage.setItem(hitlStoreKey, JSON.stringify([...next]));
        } catch {
          /* localStorage indisponivel: estado so em memoria */
        }
        return next;
      });
      api.sendMessage(id, text, ev.agent || "master").catch(() => {});
    },
    [id, hitlStoreKey],
  );

  // Polling resiliente (O-001): uma falha transitoria de UMA das 3 chamadas nao
  // pode derrubar o cockpit. allSettled aplica o que deu certo e preserva o ultimo
  // estado bom; falha vira banner "reconectando" (nao tela cheia) e reagenda com
  // backoff. Tela de erro cheia so quando nunca houve um carregamento bom.
  useEffect(() => {
    let active = true;
    let timer = 0;
    let delay = 1500;
    let everLoaded = false;
    async function tick() {
      const [s, g, f] = await Promise.allSettled([
        api.getScan(id),
        api.getGraph(id),
        api.getFindings(id),
      ]);
      if (!active) return;
      let anyFail = false;
      let latest: ScanRun | null = null;
      if (s.status === "fulfilled") {
        latest = s.value;
        everLoaded = true;
        setScan(s.value);
      } else {
        anyFail = true;
      }
      if (g.status === "fulfilled") setGraph(g.value);
      else anyFail = true;
      if (f.status === "fulfilled") setFindings(f.value);
      else anyFail = true;

      if (!everLoaded) {
        // Primeira carga nunca completou: ai sim mostra erro cheio.
        const reason = s.status === "rejected" ? s.reason : null;
        setError(reason instanceof ApiError ? reason.message : "falha ao carregar o run");
        timer = window.setTimeout(tick, Math.min(delay * 2, 15000));
        return;
      }
      setError(null);
      setReconnecting(anyFail);
      if (latest && TERMINAL.has(latest.status) && !anyFail) return; // encerrado e ok: para
      delay = anyFail ? Math.min(delay * 2, 15000) : 1500;
      timer = window.setTimeout(tick, delay);
    }
    void tick();
    return () => {
      active = false;
      window.clearTimeout(timer);
    };
  }, [id]);

  const download = useCallback(
    (format: string) => {
      api.downloadReport(id, format).catch((err) => setError(err instanceof ApiError ? err.message : "falha no relatorio"));
    },
    [id],
  );

  const sendToSysreptor = useCallback(() => {
    setSysBusy(true);
    setSysUrl(null);
    api
      .pushToSysreptor(id)
      .then((r) => setSysUrl(r.url))
      .catch((err) => setError(err instanceof ApiError ? err.message : "falha ao enviar ao SysReptor"))
      .finally(() => setSysBusy(false));
  }, [id]);

  // Continuar engajamento: novo run semeado com o grafo + checkpoint deste. O time
  // retoma de onde parou (sem refazer recon). Navega para o novo run ao criar.
  const continueEngagement = useCallback(() => {
    setResuming(true);
    api
      .resumeScan(id)
      .then((next) => navigate(`/scans/${next.id}`))
      .catch((err) => setError(err instanceof ApiError ? err.message : "falha ao continuar o engajamento"))
      .finally(() => setResuming(false));
  }, [id, navigate]);

  // Parar o scan: sinaliza o motor (control.json -> interrupt). O loop encerra entre
  // turnos ou ao sair do standby, finaliza o run (estado final + relatorio) e para o
  // sandbox. O polling reflete o status novo; nao precisa de estado de loading proprio.
  const stopScan = useCallback(() => {
    if (!window.confirm("Encerrar este scan agora? O motor finaliza o run e para o sandbox.")) return;
    api
      .interruptScan(id)
      .catch((err) => setError(err instanceof ApiError ? err.message : "falha ao parar o scan"));
  }, [id]);

  if (error)
    return (
      <div className="px-8 py-8 text-sm text-sev-critical" role="alert">
        {error}
        <div className="mt-1 text-xs text-ink-faint">
          Recarregue a pagina; se persistir, verifique se a sessao expirou (refaca o login).
        </div>
      </div>
    );
  if (!scan) return <div className="px-8 py-8 text-sm text-ink-muted">Carregando run...</div>;

  const agents = graph?.nodes.filter((n) => n.kind === "agent") ?? [];
  const sorted = [...findings].sort((a, b) => SEV_RANK[b.severity] - SEV_RANK[a.severity]);
  const isLive = !TERMINAL.has(scan.status);
  // Turnos AO VIVO: scan.turns so e persistido no fim do run (fica 0 durante). Cada
  // chamada ao modelo emite um "llm_usage", entao contamos esses eventos como turnos
  // em tempo real; cai para scan.turns se ainda nao houver eventos.
  const liveTurns = events.filter((e) => e.kind === "llm_usage").length || scan.turns;
  // O-011: em single-agent / inicio ainda nao ha nos de agente no grafo; o
  // orquestrador conta como ativo para o strip nao mostrar "0 ativos" num run vivo.
  const runningAgents = agents.filter((a) => a.status === "running").length;
  const ag = {
    ativos: agents.length === 0 && isLive ? 1 : runningAgents,
    concluidos: agents.filter((a) => a.status === "done").length,
    falhos: agents.filter((a) => a.status === "failed").length,
  };

  return (
    <div className="mx-auto w-full max-w-[1760px] px-6 py-7">
      <Link to={`/engagements/${scan.engagement_id}`} className="text-xs text-ink-muted hover:text-ink">
        ← Engajamento
      </Link>
      <header className="mt-2 flex flex-wrap items-center justify-between gap-3 border-b border-line pb-5">
        <div className="min-w-0">
          <p className="label">
            Run · modo {scan.scan_mode}
            {scan.resumed_from && <span className="ml-2 text-gold/80">· continuação</span>}
          </p>
          <h1 className="mt-1 truncate font-mono text-xl font-semibold text-ink">{scan.target}</h1>
        </div>
        <div className="flex shrink-0 items-center gap-3">
          {!isLive && (
            <button
              type="button"
              onClick={continueEngagement}
              disabled={resuming}
              title="Novo run partindo do grafo e do checkpoint deste (retoma de onde parou)"
              className="flex items-center gap-1.5 rounded-md bg-gold px-4 py-2 text-sm font-bold text-black transition hover:brightness-110 disabled:cursor-not-allowed disabled:opacity-50"
            >
              <RotateCw className={`h-4 w-4 ${resuming ? "animate-spin" : ""}`} />
              {resuming ? "Continuando…" : "Continuar engajamento"}
            </button>
          )}
          {isLive && (
            <button
              type="button"
              onClick={stopScan}
              title="Encerra o scan agora: o motor finaliza o run (estado final + relatorio) e para o sandbox"
              className="rounded-md border border-sev-critical/50 px-3 py-2 text-sm font-semibold text-sev-critical transition hover:bg-sev-critical/10"
            >
              Parar
            </button>
          )}
          <StatusPill status={scan.status} />
        </div>
      </header>

      {/* Status strip ao vivo (cockpit): estado + agentes + metricas sempre visiveis. */}
      <div className="mt-3 flex flex-wrap items-center gap-2 text-xs" aria-live="polite">
        <span className={`chip ${isLive ? "border-ok/40 text-ok" : "text-ink-muted"}`}>
          <span className={`h-1.5 w-1.5 rounded-full bg-current ${isLive ? "animate-pulse-soft" : ""}`} />
          {isLive ? "ao vivo" : "encerrado"}
        </span>
        {reconnecting && (
          <span className="chip border-sev-high/40 text-sev-high" title="falha transitoria ao atualizar; tentando de novo">
            <span className="h-1.5 w-1.5 rounded-full bg-current animate-pulse-soft" />
            reconectando...
          </span>
        )}
        <StripMetric n={ag.ativos} label="ativos" cls="text-cyan" dot="bg-cyan" />
        <StripMetric n={ag.concluidos} label="concluídos" cls="text-ok" dot="bg-ok" />
        <StripMetric n={ag.falhos} label="falhos" cls="text-sev-critical" dot="bg-sev-critical" />
        <StripMetric n={findings.length || scan.finding_count} label="findings" cls="text-gold" dot="bg-gold" />
        <StripMetric n={liveTurns} label="turnos" cls="text-ink" dot="bg-ink-faint" />
        {scan.tokens_in + scan.tokens_out > 0 && (
          <span
            className="chip text-ink"
            title={`entrada ${scan.tokens_in} · saida ${scan.tokens_out} · cache ${scan.cached_tokens}`}
          >
            <span className="h-1.5 w-1.5 rounded-full bg-violet-400" />
            <span className="font-mono font-semibold">{fmtTokens(scan.tokens_in + scan.tokens_out)}</span>
            <span className="text-ink-faint">tokens</span>
          </span>
        )}
        {scan.cost_usd > 0 && (
          <span className="chip text-ok" title="custo estimado (preco aproximado por modelo)">
            <span className="h-1.5 w-1.5 rounded-full bg-ok" />
            <span className="font-mono font-semibold">${scan.cost_usd.toFixed(2)}</span>
          </span>
        )}
        <span className="chip text-ink-faint">iniciado {formatDate(scan.started_at)}</span>
      </div>

      {agents.length > 0 && <KillChainStepper agents={agents} live={isLive} />}

      {scan.refused_reason && (
        <p className="mt-4 rounded border border-sev-critical/40 bg-sev-critical/10 px-4 py-2.5 text-sm text-sev-critical">
          {scan.status === "refused" ? "Recusado pelo guard: " : "Erro: "}
          {scan.refused_reason}
        </p>
      )}

      {/* Pergunta do agente ao operador: FIXA no topo, teste em stand-by ate responder. */}
      {pendingQuestions.length > 0 && (
        <div className="mt-4 space-y-2">
          {pendingQuestions.map((q) => (
            <OperatorQuestionBanner key={q.ts} ev={q} onRespond={respondQuestion} />
          ))}
        </div>
      )}

      {/* Aprovacao HITL: um banner SIM/NAO por agente pendente (nunca mais "digite aprovar"). */}
      {pendingHitls.length > 0 && (
        <div className="mt-4 space-y-2">
          {pendingHitls.map((h) => (
            <div
              key={h.ts}
              className="rounded-lg border-2 border-gold/60 bg-gold/10 px-4 py-3 shadow-panel"
            >
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="min-w-0 flex-1">
                  <p className="label flex items-center gap-1.5 text-gold">
                    <ShieldAlert className="h-4 w-4" /> Aprovação necessária · {h.agent}
                  </p>
                  <p className="mt-1 text-sm text-ink">{h.risk ?? "ação de alto impacto"}</p>
                  {h.command && (
                    <pre className="mt-2 max-h-28 overflow-auto whitespace-pre-wrap break-words rounded-md border border-line bg-base/70 p-2 font-mono text-[11px] text-ink-muted">
                      {h.command}
                    </pre>
                  )}
                </div>
                <div className="flex shrink-0 gap-2">
                  <button
                    type="button"
                    onClick={() => respondHitl(h, true)}
                    className="flex items-center gap-1.5 rounded-md bg-ok px-5 py-2 text-sm font-bold text-black transition hover:brightness-110"
                  >
                    <ThumbsUp className="h-4 w-4" /> SIM
                  </button>
                  <button
                    type="button"
                    onClick={() => respondHitl(h, false)}
                    className="flex items-center gap-1.5 rounded-md bg-sev-high px-5 py-2 text-sm font-bold text-black transition hover:brightness-110"
                  >
                    <ThumbsDown className="h-4 w-4" /> NÃO
                  </button>
                </div>
              </div>
            </div>
          ))}
        </div>
      )}

      {/* COCKPIT: console (comandos/execucao) + Sala dos agentes (conversa) lado a lado */}
      <div className="mt-5 grid gap-5 xl:grid-cols-[1.6fr_1fr]">
        <div className="min-w-0 rounded-lg ring-1 ring-gold/25">
          <AgentConsole
            live={isLive}
            events={events}
            stale={stale}
            filterAgent={selectedAgent}
            onClearFilter={() => setSelectedAgent(null)}
          />
        </div>
        <AgentChat events={events} live={isLive} scanId={scan.id} filterAgent={selectedAgent} />
      </div>

      {/* Graph of Agents (mapa mental) - expansivel */}
      <section
        className={`relative mt-6 ${
          graphExpanded ? "h-[82vh]" : "h-[40vh]"
        } min-h-[300px] overflow-hidden rounded-lg border border-line bg-surface-inset shadow-panel transition-[height] duration-200`}
      >
        <AgentGraph
          data={graph}
          events={events}
          onSelectAgent={setSelectedAgent}
          expanded={graphExpanded}
          onToggleExpand={() => setGraphExpanded((v) => !v)}
          onOperatorOrder={
            isLive
              ? (text) => {
                  api
                    .sendMessage(scan.id, text, "master")
                    .catch((err) =>
                      setError(err instanceof ApiError ? err.message : "falha ao enviar ordem"),
                    );
                }
              : undefined
          }
        />
        <div className="pointer-events-none absolute left-4 top-4 flex items-center gap-2">
          <span className="chip font-mono">{graph?.nodes.length ?? 0} nos</span>
        </div>
        <div className="absolute inset-x-4 bottom-4 flex flex-wrap items-end justify-between gap-4">
          <Legend />
          <div className="w-52 rounded border border-line bg-base/70 p-3 backdrop-blur">
            <CoverageMeter covered={graph?.coverage.covered ?? 0} total={graph?.coverage.total ?? 0} />
          </div>
        </div>
      </section>

      <div className="mt-6">
        <ArtifactsPanel
          scanId={scan.id}
          live={isLive}
          target={scan.target}
          resumedFrom={scan.resumed_from}
        />
      </div>

      {/* Descobertas (assets + notas) junto do bloco de resultados/findings. */}
      <div className="mt-6">
        <DiscoveriesPanel scanId={scan.id} live={isLive} />
      </div>

      <div className="mt-6 grid gap-6 lg:grid-cols-[1fr_300px]">
        <section className="min-w-0">
          <h2 className="label mb-3">Findings provados</h2>
          {sorted.length === 0 ? (
            <div className="panel px-5 py-10 text-center text-sm text-ink-muted">
              {isLive ? "Aguardando findings do Graph of Agents..." : "Nenhum finding provado neste run."}
            </div>
          ) : (
            <div className="space-y-2.5">
              {sorted.map((f) => (
                <FindingCard key={f.id} finding={f} />
              ))}
            </div>
          )}
        </section>

        <aside className="space-y-6">
          <div className="panel p-5">
            <h3 className="label mb-3">Agentes</h3>
            {agents.length === 0 ? (
              <p className="text-xs text-ink-faint">Sem agentes despachados.</p>
            ) : (
              <ul className="space-y-2">
                {agents.map((a) => (
                  <li key={a.id} className="flex items-center justify-between gap-2 text-sm">
                    <span className="truncate text-ink">{a.role ?? "agente"}</span>
                    <span className={`h-2 w-2 shrink-0 rounded-full ${a.status === "running" ? "bg-cyan animate-pulse-soft" : a.status === "done" ? "bg-ok" : a.status === "failed" ? "bg-sev-critical" : "bg-ink-faint"}`} />
                  </li>
                ))}
              </ul>
            )}
          </div>

          <div className="panel p-5">
            <h3 className="label mb-3">Relatorio</h3>
            <div className="grid grid-cols-3 gap-2">
              {REPORT_FORMATS.map((fmt) => (
                <button key={fmt} onClick={() => download(fmt)} className="btn-ghost justify-center px-2 py-1.5 text-xs uppercase">
                  {fmt}
                </button>
              ))}
            </div>
            <button
              onClick={sendToSysreptor}
              disabled={sysBusy}
              className="btn-primary mt-3 w-full justify-center px-2 py-2 text-xs"
            >
              {sysBusy ? "Enviando ao SysReptor..." : "Enviar ao SysReptor"}
            </button>
            {sysUrl && (
              <a
                href={sysUrl}
                target="_blank"
                rel="noreferrer"
                className="mt-2 block text-[11px] text-cyan hover:underline"
              >
                Abrir relatório no SysReptor →
              </a>
            )}
          </div>
        </aside>
      </div>
    </div>
  );
}

function StripMetric({ n, label, cls, dot }: { n: number; label: string; cls: string; dot: string }) {
  return (
    <span className={`chip ${cls}`}>
      <span className={`h-1.5 w-1.5 rounded-full ${dot}`} />
      <span className="font-mono font-semibold">{n}</span>
      <span className="text-ink-faint">{label}</span>
    </span>
  );
}
