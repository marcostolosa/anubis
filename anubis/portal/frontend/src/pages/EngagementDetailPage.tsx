import { type FormEvent, useEffect, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";

import { api, ApiError } from "../api";
import { Empty, formatDate, Spinner, StatusPill } from "../components/ui";
import type { Engagement, ScanMode, ScanRun } from "../types";

const MODES: { value: ScanMode; label: string; note: string }[] = [
  { value: "quick", label: "Quick", note: "superficie minima, poucos turnos" },
  { value: "balanced", label: "Balanced", note: "varredura padrao, agente unico" },
  { value: "deep", label: "Deep", note: "Graph of Agents, cobertura ampla" },
];

function LaunchScan({ engagementId }: { engagementId: string }) {
  const navigate = useNavigate();
  const [target, setTarget] = useState("");
  const [mode, setMode] = useState<ScanMode>("balanced");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(event: FormEvent) {
    event.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const scan = await api.launchScan(engagementId, target, mode);
      navigate(`/scans/${scan.id}`);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "falha ao disparar scan");
    } finally {
      setBusy(false);
    }
  }

  return (
    <form onSubmit={submit} className="panel p-5">
      <h3 className="text-sm font-semibold">Disparar scan</h3>
      <p className="mt-1 text-xs text-ink-muted">
        O alvo precisa estar dentro do escopo e da janela da RoE.
      </p>
      <div className="mt-4 space-y-3">
        <input
          className="field font-mono text-sm"
          placeholder="https://app.example.com"
          value={target}
          onChange={(e) => setTarget(e.target.value)}
          required
        />
        <div className="grid grid-cols-3 gap-2">
          {MODES.map((m) => (
            <button
              type="button"
              key={m.value}
              onClick={() => setMode(m.value)}
              title={m.note}
              className={`rounded border px-2 py-2 text-xs font-medium transition ${
                mode === m.value
                  ? "border-cyan/50 bg-cyan/10 text-cyan"
                  : "border-line bg-surface-inset text-ink-muted hover:border-line-strong"
              }`}
            >
              {m.label}
            </button>
          ))}
        </div>
        <p className="text-[11px] text-ink-faint">{MODES.find((m) => m.value === mode)?.note}</p>
      </div>
      {error && (
        <p className="mt-3 rounded border border-sev-critical/40 bg-sev-critical/10 px-3 py-2 text-xs text-sev-critical">
          {error}
        </p>
      )}
      <button type="submit" className="btn-primary mt-4 w-full" disabled={busy}>
        {busy ? "Disparando..." : "Disparar scan autorizado"}
      </button>
    </form>
  );
}

function RoESummary({ engagement }: { engagement: Engagement }) {
  const { roe } = engagement;
  return (
    <div className="panel p-5">
      <div className="flex items-center justify-between">
        <h3 className="text-sm font-semibold">Regras de engajamento</h3>
        <span className="chip border-gold/30 text-gold">
          <span className="h-1.5 w-1.5 rounded-full bg-gold" />
          {roe.authorized_by ?? "sem assinatura"}
        </span>
      </div>
      <dl className="mt-4 space-y-3 text-sm">
        <Field label="Cliente" value={roe.client} />
        <Field label="Janela" value={roe.window ?? "nao definida"} mono />
        <Field label="Timezone" value={roe.timezone} mono />
        <div>
          <dt className="label mb-1.5">In scope</dt>
          <div className="flex flex-wrap gap-1.5">
            {roe.in_scope.map((s) => (
              <code key={s} className="rounded bg-surface-inset px-2 py-0.5 text-xs text-cyan">
                {s}
              </code>
            ))}
          </div>
        </div>
        {roe.out_of_scope.length > 0 && (
          <div>
            <dt className="label mb-1.5">Out of scope</dt>
            <div className="flex flex-wrap gap-1.5">
              {roe.out_of_scope.map((s) => (
                <code key={s} className="rounded bg-surface-inset px-2 py-0.5 text-xs text-sev-high">
                  {s}
                </code>
              ))}
            </div>
          </div>
        )}
      </dl>
    </div>
  );
}

function Field({ label, value, mono }: { label: string; value: string; mono?: boolean }) {
  return (
    <div className="flex items-center justify-between gap-4">
      <dt className="label">{label}</dt>
      <dd className={`truncate text-ink ${mono ? "font-mono text-xs" : ""}`}>{value}</dd>
    </div>
  );
}

export function EngagementDetailPage() {
  const { id = "" } = useParams();
  const [engagement, setEngagement] = useState<Engagement | null>(null);
  const [scans, setScans] = useState<ScanRun[] | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    Promise.all([api.getEngagement(id), api.listScans(id)])
      .then(([eng, list]) => {
        if (!active) return;
        setEngagement(eng);
        setScans(list);
      })
      .catch((err) => active && setError(err instanceof ApiError ? err.message : "falha ao carregar"));
    return () => {
      active = false;
    };
  }, [id]);

  if (error) return <div className="px-8 py-8 text-sm text-sev-critical">{error}</div>;
  if (!engagement) return <div className="px-8 py-8"><Spinner label="Carregando engajamento..." /></div>;

  return (
    <div className="mx-auto w-full max-w-[1760px] px-6 py-7">
      <Link to="/" className="text-xs text-ink-muted hover:text-ink">
        ← Engajamentos
      </Link>
      <header className="mt-2 flex items-end justify-between border-b border-line pb-5">
        <div>
          <p className="label">{engagement.roe.client}</p>
          <h1 className="mt-1 text-2xl font-semibold">{engagement.name}</h1>
        </div>
      </header>

      <div className="mt-6 grid gap-6 lg:grid-cols-[1fr_340px]">
        <section>
          <h2 className="label mb-3">Scans</h2>
          {scans === null ? (
            <Spinner label="Carregando scans..." />
          ) : scans.length === 0 ? (
            <Empty title="Nenhum scan ainda" hint="Dispare o primeiro scan autorizado deste engajamento." />
          ) : (
            <div className="panel divide-y divide-line overflow-hidden">
              {scans.map((scan) => (
                <Link
                  key={scan.id}
                  to={`/scans/${scan.id}`}
                  className="flex items-center justify-between gap-4 px-5 py-3.5 transition hover:bg-surface-raised"
                >
                  <div className="min-w-0">
                    <p className="truncate font-mono text-sm text-ink">{scan.target}</p>
                    <p className="mt-0.5 text-[11px] text-ink-faint">
                      {scan.scan_mode} · {formatDate(scan.started_at ?? scan.created_at)}
                    </p>
                  </div>
                  <div className="flex items-center gap-3">
                    {scan.finding_count > 0 && (
                      <span className="font-mono text-sm tabular-nums text-gold">
                        {scan.finding_count} finding(s)
                      </span>
                    )}
                    <StatusPill status={scan.status} />
                  </div>
                </Link>
              ))}
            </div>
          )}
        </section>

        <aside className="space-y-6">
          <LaunchScan engagementId={engagement.id} />
          <RoESummary engagement={engagement} />
        </aside>
      </div>
    </div>
  );
}
