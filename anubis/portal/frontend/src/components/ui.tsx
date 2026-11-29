import type { ReactNode } from "react";

import type { ScanStatus, Severity } from "../types";

export const SEVERITY_META: Record<Severity, { label: string; color: string; ring: string }> = {
  critical: { label: "Critica", color: "text-sev-critical", ring: "border-sev-critical/40 bg-sev-critical/10" },
  high: { label: "Alta", color: "text-sev-high", ring: "border-sev-high/40 bg-sev-high/10" },
  medium: { label: "Media", color: "text-sev-medium", ring: "border-sev-medium/40 bg-sev-medium/10" },
  low: { label: "Baixa", color: "text-sev-low", ring: "border-sev-low/40 bg-sev-low/10" },
  info: { label: "Info", color: "text-sev-info", ring: "border-sev-info/40 bg-sev-info/10" },
};

const STATUS_META: Record<ScanStatus, { label: string; cls: string; dot: string; pulse?: boolean }> = {
  queued: { label: "Na fila", cls: "text-ink-muted border-line", dot: "bg-ink-faint" },
  running: { label: "Em execucao", cls: "text-cyan border-cyan/40", dot: "bg-cyan", pulse: true },
  completed: { label: "Concluido", cls: "text-ok border-ok/40", dot: "bg-ok" },
  failed: { label: "Falhou", cls: "text-sev-high border-sev-high/40", dot: "bg-sev-high" },
  refused: { label: "Recusado", cls: "text-sev-critical border-sev-critical/40", dot: "bg-sev-critical" },
};

export function SeverityBadge({ severity, cvss }: { severity: Severity; cvss?: number | null }) {
  const meta = SEVERITY_META[severity];
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded border px-2 py-0.5 text-[11px] font-semibold uppercase tracking-wide ${meta.ring} ${meta.color}`}
    >
      {meta.label}
      {cvss != null && <span className="font-mono tabular-nums opacity-80">{cvss.toFixed(1)}</span>}
    </span>
  );
}

export function StatusPill({ status }: { status: ScanStatus }) {
  const meta = STATUS_META[status];
  return (
    <span className={`chip ${meta.cls}`}>
      <span className={`h-1.5 w-1.5 rounded-full ${meta.dot} ${meta.pulse ? "animate-pulse-soft" : ""}`} />
      {meta.label}
    </span>
  );
}

export function CoverageMeter({ covered, total }: { covered: number; total: number }) {
  const pct = total > 0 ? Math.round((covered / total) * 100) : 0;
  return (
    <div>
      <div className="mb-1 flex items-baseline justify-between">
        <span className="label">Cobertura</span>
        <span className="font-mono text-sm tabular-nums text-ink">
          {covered}/{total} <span className="text-ink-faint">· {pct}%</span>
        </span>
      </div>
      <div className="h-1.5 w-full overflow-hidden rounded-full bg-surface-inset">
        <div
          className="h-full rounded-full bg-gradient-to-r from-cyan-deep to-cyan transition-[width] duration-500"
          style={{ width: `${total > 0 ? pct : 3}%` }}
        />
      </div>
    </div>
  );
}

export function Stat({ label, value, accent }: { label: string; value: ReactNode; accent?: "gold" | "cyan" }) {
  const color = accent === "gold" ? "text-gold" : accent === "cyan" ? "text-cyan" : "text-ink";
  return (
    <div className="panel px-4 py-3">
      <div className="label">{label}</div>
      <div className={`mt-1 font-mono text-2xl font-semibold tabular-nums ${color}`}>{value}</div>
    </div>
  );
}

export function Empty({ title, hint, action }: { title: string; hint?: string; action?: ReactNode }) {
  return (
    <div className="panel flex flex-col items-center justify-center gap-3 px-6 py-14 text-center">
      <div className="h-10 w-10 rounded-full border border-line-strong bg-surface-inset" />
      <div>
        <p className="font-medium text-ink">{title}</p>
        {hint && <p className="mt-1 text-sm text-ink-muted">{hint}</p>}
      </div>
      {action}
    </div>
  );
}

export function Spinner({ label }: { label?: string }) {
  return (
    <div className="flex items-center gap-2 text-sm text-ink-muted">
      <span className="h-3.5 w-3.5 animate-spin rounded-full border-2 border-line-strong border-t-cyan" />
      {label}
    </div>
  );
}

const DATE_FMT = new Intl.DateTimeFormat("pt-BR", {
  day: "2-digit",
  month: "short",
  hour: "2-digit",
  minute: "2-digit",
});

export function formatDate(iso: string | null): string {
  if (!iso) return "—";
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? "—" : DATE_FMT.format(date);
}
