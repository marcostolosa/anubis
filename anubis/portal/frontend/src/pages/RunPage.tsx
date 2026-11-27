import { useCallback, useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";

import { api, ApiError } from "../api";
import { AgentConsole } from "../components/AgentConsole";
import { AgentGraph } from "../components/AgentGraph";
import { CoverageMeter, formatDate, SeverityBadge, Stat, StatusPill } from "../components/ui";
import { REPORT_FORMATS, type Finding, type GraphView, type ScanRun, type Severity } from "../types";

const SEV_RANK: Record<Severity, number> = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
const SEV_ACCENT: Record<Severity, string> = {
  critical: "bg-sev-critical",
  high: "bg-sev-high",
  medium: "bg-sev-medium",
  low: "bg-sev-low",
  info: "bg-sev-info",
};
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

function FindingCard({ finding }: { finding: Finding }) {
  return (
    <article className="panel relative overflow-hidden p-0">
      <span className={`absolute inset-y-0 left-0 w-1 ${SEV_ACCENT[finding.severity]}`} aria-hidden />
      <div className="p-5 pl-6">
        <div className="flex items-start justify-between gap-3">
          <h3 className="text-base font-semibold leading-snug text-ink">{finding.title}</h3>
          <SeverityBadge severity={finding.severity} cvss={finding.cvss} />
        </div>

        <div className="mt-2.5 flex flex-wrap items-center gap-2 text-[11px]">
          <code className="rounded bg-surface-inset px-1.5 py-0.5 font-mono text-ink-muted">
            {finding.id}
          </code>
          {finding.owasp && <span className="chip">{finding.owasp}</span>}
          <span className="chip capitalize">{finding.status}</span>
        </div>

        {finding.description && (
          <p className="mt-4 max-w-[72ch] whitespace-pre-wrap text-[13.5px] leading-[1.75] text-ink">
            {finding.description}
          </p>
        )}

        {finding.poc && (
          <div className="mt-4">
            <p className="label mb-1.5 text-cyan/80">Prova de conceito</p>
            <pre className="overflow-x-auto rounded-md border border-line bg-base/70 p-3.5 font-mono text-xs leading-relaxed text-ink-muted">
              {finding.poc}
            </pre>
          </div>
        )}
      </div>
    </article>
  );
}

export function RunPage() {
  const { id = "" } = useParams();
  const [scan, setScan] = useState<ScanRun | null>(null);
  const [graph, setGraph] = useState<GraphView | null>(null);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    let timer = 0;
    async function tick() {
      try {
        const [s, g, f] = await Promise.all([api.getScan(id), api.getGraph(id), api.getFindings(id)]);
        if (!active) return;
        setScan(s);
        setGraph(g);
        setFindings(f);
        if (!TERMINAL.has(s.status)) timer = window.setTimeout(tick, 1500);
      } catch (err) {
        if (active) setError(err instanceof ApiError ? err.message : "falha ao carregar o run");
      }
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

  if (error) return <div className="px-8 py-8 text-sm text-sev-critical">{error}</div>;
  if (!scan) return <div className="px-8 py-8 text-sm text-ink-muted">Carregando run...</div>;

  const agents = graph?.nodes.filter((n) => n.kind === "agent") ?? [];
  const sorted = [...findings].sort((a, b) => SEV_RANK[b.severity] - SEV_RANK[a.severity]);
  const isLive = !TERMINAL.has(scan.status);

  return (
    <div className="mx-auto w-full max-w-[1760px] px-6 py-7">
      <Link to={`/engagements/${scan.engagement_id}`} className="text-xs text-ink-muted hover:text-ink">
        ← Engajamento
      </Link>
      <header className="mt-2 flex flex-wrap items-center justify-between gap-3 border-b border-line pb-5">
        <div className="min-w-0">
          <p className="label">Run · modo {scan.scan_mode}</p>
          <h1 className="mt-1 truncate font-mono text-xl font-semibold text-ink">{scan.target}</h1>
        </div>
        <StatusPill status={scan.status} />
      </header>

      {scan.refused_reason && (
        <p className="mt-4 rounded border border-sev-critical/40 bg-sev-critical/10 px-4 py-2.5 text-sm text-sev-critical">
          {scan.status === "refused" ? "Recusado pelo guard: " : "Erro: "}
          {scan.refused_reason}
        </p>
      )}

      {/* COCKPIT: console ao vivo dos agentes - peca central (interromper + conversar) */}
      <div className="mt-5 rounded-lg ring-1 ring-gold/25">
        <AgentConsole scanId={scan.id} live={isLive} />
      </div>

      <div className="mt-5 grid grid-cols-2 gap-4 sm:grid-cols-4">
        <Stat label="Findings" value={scan.finding_count} accent="gold" />
        <Stat label="Turnos" value={scan.turns} accent="cyan" />
        <Stat label="Agentes" value={agents.length} />
        <Stat label="Iniciado" value={<span className="text-sm text-ink">{formatDate(scan.started_at)}</span>} />
      </div>

      {/* Graph of Agents em 3D (abaixo do console) */}
      <section className="relative mt-6 h-[40vh] min-h-[300px] overflow-hidden rounded-lg border border-line bg-surface-inset shadow-panel">
        <AgentGraph data={graph} />
        <div className="pointer-events-none absolute left-4 top-4 flex items-center gap-2">
          <span className={`chip ${isLive ? "border-cyan/40 text-cyan" : "text-ink-muted"}`}>
            <span className={`h-1.5 w-1.5 rounded-full bg-current ${isLive ? "animate-pulse-soft" : ""}`} />
            {isLive ? "ao vivo" : graph?.live ? "dual-graph" : "topologia base"}
          </span>
          <span className="chip font-mono">{graph?.nodes.length ?? 0} nos</span>
        </div>
        <div className="absolute inset-x-4 bottom-4 flex flex-wrap items-end justify-between gap-4">
          <Legend />
          <div className="w-52 rounded border border-line bg-base/70 p-3 backdrop-blur">
            <CoverageMeter covered={graph?.coverage.covered ?? 0} total={graph?.coverage.total ?? 0} />
          </div>
        </div>
      </section>

      <div className="mt-6 grid gap-6 lg:grid-cols-[1fr_300px]">
        <section>
          <h2 className="label mb-3">Findings provados</h2>
          {sorted.length === 0 ? (
            <div className="panel px-5 py-10 text-center text-sm text-ink-muted">
              {isLive ? "Aguardando findings do Graph of Agents..." : "Nenhum finding provado neste run."}
            </div>
          ) : (
            <div className="grid gap-4 2xl:grid-cols-2">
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
          </div>
        </aside>
      </div>
    </div>
  );
}
