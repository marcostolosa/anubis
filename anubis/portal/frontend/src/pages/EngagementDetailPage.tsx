import { type FormEvent, useEffect, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";

import { api, ApiError } from "../api";
import { Empty, formatDate, Spinner, StatusPill } from "../components/ui";
import type { Engagement, ScanMode, ScanRun } from "../types";
import { PivotToggle } from "./EngagementsPage";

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

  // Whitebox: codigo-fonte opcional (caminho no host OU upload .zip).
  const [srcMode, setSrcMode] = useState<"none" | "host" | "zip">("none");
  const [hostPath, setHostPath] = useState("");
  const [zip, setZip] = useState<{ path: string; files: number } | null>(null);
  const [upBusy, setUpBusy] = useState(false);

  async function onZip(file: File | undefined) {
    if (!file) return;
    setUpBusy(true);
    setError(null);
    try {
      const r = await api.uploadSource(file);
      setZip({ path: r.source_path, files: r.files });
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "falha no upload do codigo");
      setZip(null);
    } finally {
      setUpBusy(false);
    }
  }

  async function submit(event: FormEvent) {
    event.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const sourcePath =
        srcMode === "host" ? hostPath.trim() || null : srcMode === "zip" ? zip?.path ?? null : null;
      const scan = await api.launchScan(engagementId, target, mode, sourcePath);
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

      <div className="mt-4 border-t border-line pt-4">
        <p className="label mb-2">Codigo-fonte · whitebox (opcional)</p>
        <div className="grid grid-cols-3 gap-2">
          {([
            { v: "none", l: "Nenhum" },
            { v: "host", l: "Pasta no host" },
            { v: "zip", l: "Upload .zip" },
          ] as const).map((o) => (
            <button
              type="button"
              key={o.v}
              onClick={() => setSrcMode(o.v)}
              className={`rounded border px-2 py-2 text-xs font-medium transition ${
                srcMode === o.v
                  ? "border-gold/50 bg-gold/10 text-gold"
                  : "border-line bg-surface-inset text-ink-muted hover:border-line-strong"
              }`}
            >
              {o.l}
            </button>
          ))}
        </div>

        {srcMode === "host" && (
          <>
            <input
              className="field mt-2 font-mono text-xs"
              placeholder="/caminho/do/codigo (acessivel ao container do portal)"
              value={hostPath}
              onChange={(e) => setHostPath(e.target.value)}
            />
            <p className="mt-1 text-[11px] text-ink-faint">
              O caminho precisa estar montado no container do portal (volume no
              docker-compose) para ser lido.
            </p>
          </>
        )}

        {srcMode === "zip" && (
          <div className="mt-2">
            <input
              type="file"
              accept=".zip"
              onChange={(e) => onZip(e.target.files?.[0])}
              className="block w-full text-xs text-ink-muted file:mr-3 file:rounded file:border-0 file:bg-surface-raised file:px-3 file:py-1.5 file:text-ink hover:file:bg-line"
            />
            {upBusy && <p className="mt-1 text-[11px] text-ink-muted">enviando codigo...</p>}
            {zip && (
              <p className="mt-1 text-[11px] text-ok">codigo carregado: {zip.files} arquivos</p>
            )}
          </div>
        )}

        {srcMode !== "none" && (
          <p className="mt-2 text-[11px] text-ink-faint">
            Os agentes rodam SAST source-aware (semgrep, bandit, gitleaks, trivy fs, ast-grep)
            no codigo e correlacionam cada finding a arquivo:linha.
          </p>
        )}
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

function lines(text: string): string[] {
  return text
    .split("\n")
    .map((l) => l.trim())
    .filter(Boolean);
}

function EditEngagement({
  engagement,
  onSaved,
  onCancel,
}: {
  engagement: Engagement;
  onSaved: (e: Engagement) => void;
  onCancel: () => void;
}) {
  const { roe } = engagement;
  const [name, setName] = useState(engagement.name);
  const [objective, setObjective] = useState(engagement.objective);
  const [client, setClient] = useState(roe.client);
  const [inScope, setInScope] = useState(roe.in_scope.join("\n"));
  const [outScope, setOutScope] = useState(roe.out_of_scope.join("\n"));
  const [windowSpec, setWindowSpec] = useState(roe.window ?? "");
  const [timezone, setTimezone] = useState(roe.timezone);
  const [authorizedBy, setAuthorizedBy] = useState(roe.authorized_by ?? "");
  const [expandOnPivot, setExpandOnPivot] = useState(roe.expand_on_pivot ?? true);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(event: FormEvent) {
    event.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const updated = await api.updateEngagement(
        engagement.id,
        name,
        {
          client,
          in_scope: lines(inScope),
          out_of_scope: lines(outScope),
          window: windowSpec.trim() || null,
          timezone: timezone.trim() || "UTC",
          authorized_by: authorizedBy,
          expand_on_pivot: expandOnPivot,
        },
        objective,
      );
      onSaved(updated);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "falha ao salvar");
    } finally {
      setBusy(false);
    }
  }

  return (
    <form onSubmit={submit} className="panel p-5">
      <div className="mb-3 flex items-center justify-between">
        <h3 className="text-sm font-semibold">Editar engajamento</h3>
        <button type="button" onClick={onCancel} className="btn-quiet px-2 py-1 text-xs">
          Cancelar
        </button>
      </div>
      <div className="space-y-3 text-sm">
        <label className="block">
          <span className="label mb-1">Nome</span>
          <input className="field" value={name} onChange={(e) => setName(e.target.value)} required />
        </label>
        <label className="block">
          <span className="label mb-1">Objetivo</span>
          <textarea className="field min-h-14" value={objective} onChange={(e) => setObjective(e.target.value)} />
        </label>
        <label className="block">
          <span className="label mb-1">Cliente</span>
          <input className="field" value={client} onChange={(e) => setClient(e.target.value)} required />
        </label>
        <div className="grid grid-cols-2 gap-2">
          <label className="block">
            <span className="label mb-1">Janela</span>
            <input
              className="field font-mono text-xs"
              value={windowSpec}
              onChange={(e) => setWindowSpec(e.target.value)}
              placeholder="2026-01-01..2026-12-31"
            />
          </label>
          <label className="block">
            <span className="label mb-1">Timezone</span>
            <input className="field font-mono text-xs" value={timezone} onChange={(e) => setTimezone(e.target.value)} />
          </label>
        </div>
        <p className="text-[11px] text-ink-faint">
          Janela vazia = sempre autorizada. Formato: AAAA-MM-DD..AAAA-MM-DD (fuso do campo Timezone).
        </p>
        <label className="block">
          <span className="label mb-1">In scope (um por linha)</span>
          <textarea className="field min-h-16 font-mono text-xs" value={inScope} onChange={(e) => setInScope(e.target.value)} required />
        </label>
        <label className="block">
          <span className="label mb-1">Out of scope (um por linha)</span>
          <textarea className="field min-h-12 font-mono text-xs" value={outScope} onChange={(e) => setOutScope(e.target.value)} />
        </label>
        <label className="block">
          <span className="label mb-1">Autorizado por</span>
          <input className="field" value={authorizedBy} onChange={(e) => setAuthorizedBy(e.target.value)} required />
        </label>
        <PivotToggle checked={expandOnPivot} onChange={setExpandOnPivot} />
      </div>
      {error && (
        <p className="mt-3 rounded border border-sev-critical/40 bg-sev-critical/10 px-3 py-2 text-xs text-sev-critical">
          {error}
        </p>
      )}
      <button type="submit" className="btn-primary mt-4 w-full" disabled={busy}>
        {busy ? "Salvando..." : "Salvar alteracoes"}
      </button>
    </form>
  );
}

function RoESummary({
  engagement,
  onUpdated,
}: {
  engagement: Engagement;
  onUpdated: (e: Engagement) => void;
}) {
  const { roe } = engagement;
  const [editing, setEditing] = useState(false);

  if (editing) {
    return (
      <EditEngagement
        engagement={engagement}
        onSaved={(e) => {
          onUpdated(e);
          setEditing(false);
        }}
        onCancel={() => setEditing(false)}
      />
    );
  }

  return (
    <div className="panel p-5">
      <div className="flex items-center justify-between">
        <h3 className="text-sm font-semibold">Regras de engajamento</h3>
        <div className="flex items-center gap-2">
          <button type="button" onClick={() => setEditing(true)} className="btn-quiet px-2 py-1 text-xs">
            Editar
          </button>
          <span className="chip border-gold/30 text-gold">
            <span className="h-1.5 w-1.5 rounded-full bg-gold" />
            {roe.authorized_by ?? "sem assinatura"}
          </span>
        </div>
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
          <RoESummary engagement={engagement} onUpdated={setEngagement} />
        </aside>
      </div>
    </div>
  );
}
