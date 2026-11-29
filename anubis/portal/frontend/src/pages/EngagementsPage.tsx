import { type FormEvent, type ReactNode, useEffect, useState } from "react";
import { Link } from "react-router-dom";

import { api, ApiError, type RoEInput } from "../api";
import { Empty, formatDate, Spinner } from "../components/ui";
import type { Engagement } from "../types";

function lines(value: string): string[] {
  return value
    .split("\n")
    .map((v) => v.trim())
    .filter(Boolean);
}

function NewEngagement({
  onCreated,
  onCancel,
}: {
  onCreated: (engagement: Engagement) => void;
  onCancel: () => void;
}) {
  const [name, setName] = useState("");
  const [objective, setObjective] = useState("");
  const [client, setClient] = useState("");
  const [inScope, setInScope] = useState("");
  const [outScope, setOutScope] = useState("");
  const [windowStart, setWindowStart] = useState("");
  const [windowEnd, setWindowEnd] = useState("");
  const [timezone, setTimezone] = useState("UTC");
  const [authorizedBy, setAuthorizedBy] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(event: FormEvent) {
    event.preventDefault();
    setError(null);
    // Janela opcional: ambas em branco = cliente nao restringiu data (liberado).
    // Exigimos as duas datas juntas ou nenhuma.
    if ((windowStart && !windowEnd) || (!windowStart && windowEnd)) {
      setError("Janela: preencha a data inicial e a final, ou deixe ambas em branco (sem restricao de data).");
      return;
    }
    if (windowStart && windowEnd && windowEnd < windowStart) {
      setError("Janela: a data final nao pode ser anterior a inicial.");
      return;
    }
    setBusy(true);
    const roe: RoEInput = {
      client,
      in_scope: lines(inScope),
      out_of_scope: lines(outScope),
      window: windowStart && windowEnd ? `${windowStart}..${windowEnd}` : null,
      timezone: timezone.trim() || "UTC",
      authorized_by: authorizedBy,
    };
    try {
      const created = await api.createEngagement(name, roe, objective);
      onCreated(created);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "falha ao criar engajamento");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="fixed inset-0 z-20 flex justify-end bg-black/50 backdrop-blur-sm">
      <form
        onSubmit={submit}
        className="h-full w-full max-w-lg animate-fade-up overflow-y-auto border-l border-line bg-surface p-7 shadow-panel"
      >
        <div className="flex items-start justify-between">
          <div>
            <h2 className="text-lg font-semibold">Novo engajamento</h2>
            <p className="mt-1 text-sm text-ink-muted">
              A RoE define o escopo autorizado. O guard a revalida em todo scan.
            </p>
          </div>
          <button type="button" onClick={onCancel} className="btn-quiet px-2 py-1 text-sm">
            Fechar
          </button>
        </div>

        <div className="mt-6 space-y-4">
          <Labelled label="Nome do engajamento">
            <input className="field" value={name} onChange={(e) => setName(e.target.value)} required placeholder="ACME Web App Q4" />
          </Labelled>
          <Labelled label="Objetivo" hint="o scan so termina ao cumprir isto ou esgotar o budget">
            <textarea className="field min-h-16" value={objective} onChange={(e) => setObjective(e.target.value)} placeholder="Ex.: capturar as flags user.txt e root.txt do alvo" />
          </Labelled>
          <Labelled label="Cliente">
            <input className="field" value={client} onChange={(e) => setClient(e.target.value)} required placeholder="ACME Corp" />
          </Labelled>
          <Labelled label="Autorizado por" hint="Quem assinou a RoE">
            <input className="field" value={authorizedBy} onChange={(e) => setAuthorizedBy(e.target.value)} required placeholder="CISO ACME" />
          </Labelled>
          <Labelled label="Janela autorizada" hint="Em branco = sem restricao de data (liberado)">
            <div className="grid grid-cols-[1fr_auto_1fr] items-center gap-2">
              <input type="date" className="field" value={windowStart} max={windowEnd || undefined} onChange={(e) => setWindowStart(e.target.value)} aria-label="Data inicial da janela" />
              <span className="text-ink-faint">ate</span>
              <input type="date" className="field" value={windowEnd} min={windowStart || undefined} onChange={(e) => setWindowEnd(e.target.value)} aria-label="Data final da janela" />
            </div>
          </Labelled>
          <Labelled label="Timezone" hint="IANA; so vale se a janela estiver definida">
            <input className="field" value={timezone} onChange={(e) => setTimezone(e.target.value)} placeholder="UTC" />
          </Labelled>
          <Labelled label="In scope" hint="Um host, dominio ou CIDR por linha">
            <textarea className="field min-h-24 font-mono text-xs" value={inScope} onChange={(e) => setInScope(e.target.value)} required placeholder={"*.example.com\nexample.com\n10.0.0.0/24"} />
          </Labelled>
          <Labelled label="Out of scope" hint="Opcional, um por linha">
            <textarea className="field min-h-16 font-mono text-xs" value={outScope} onChange={(e) => setOutScope(e.target.value)} placeholder="admin.example.com" />
          </Labelled>
        </div>

        {error && (
          <p className="mt-4 rounded border border-sev-critical/40 bg-sev-critical/10 px-3 py-2 text-sm text-sev-critical">
            {error}
          </p>
        )}

        <div className="mt-6 flex gap-2">
          <button type="submit" className="btn-primary" disabled={busy}>
            {busy ? "Selando..." : "Selar engajamento"}
          </button>
          <button type="button" onClick={onCancel} className="btn-ghost">
            Cancelar
          </button>
        </div>
      </form>
    </div>
  );
}

function Labelled({ label, hint, children }: { label: string; hint?: string; children: ReactNode }) {
  return (
    <label className="block">
      <span className="label mb-1.5 flex items-center justify-between">
        {label}
        {hint && <span className="normal-case tracking-normal text-ink-faint">{hint}</span>}
      </span>
      {children}
    </label>
  );
}

export function EngagementsPage() {
  const [engagements, setEngagements] = useState<Engagement[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [showNew, setShowNew] = useState(false);

  useEffect(() => {
    api
      .listEngagements()
      .then(setEngagements)
      .catch((err) => setError(err instanceof ApiError ? err.message : "falha ao carregar"));
  }, []);

  async function remove(engagement: Engagement) {
    const ok = window.confirm(
      `Excluir o engajamento "${engagement.name}" e TODOS os seus scans?\n\nEsta acao nao pode ser desfeita.`,
    );
    if (!ok) return;
    try {
      await api.deleteEngagement(engagement.id);
      setEngagements((prev) => (prev ?? []).filter((x) => x.id !== engagement.id));
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "falha ao excluir");
    }
  }

  return (
    <div className="mx-auto w-full max-w-[1760px] px-6 py-7">
      <header className="flex items-end justify-between border-b border-line pb-5">
        <div>
          <p className="label">Operacoes</p>
          <h1 className="mt-1 text-2xl font-semibold">Engajamentos</h1>
        </div>
        <button className="btn-primary" onClick={() => setShowNew(true)}>
          Novo engajamento
        </button>
      </header>

      {error && <p className="mt-6 text-sm text-sev-critical">{error}</p>}

      <div className="mt-6">
        {engagements === null ? (
          <Spinner label="Carregando engajamentos..." />
        ) : engagements.length === 0 ? (
          <Empty
            title="Nenhum engajamento ainda"
            hint="Crie o primeiro engajamento com a RoE do cliente para disparar scans."
            action={
              <button className="btn-ghost" onClick={() => setShowNew(true)}>
                Novo engajamento
              </button>
            }
          />
        ) : (
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4 2xl:grid-cols-5">
            {engagements.map((e) => (
              <div key={e.id} className="group relative">
                <Link
                  to={`/engagements/${e.id}`}
                  className="panel block p-5 transition hover:-translate-y-0.5 hover:border-line-strong"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="chip">{e.roe.client || "cliente"}</span>
                    <span className="font-mono text-[11px] text-ink-faint transition-opacity group-hover:opacity-0">
                      {formatDate(e.created_at)}
                    </span>
                  </div>
                  <h3 className="mt-3 text-base font-semibold text-ink group-hover:text-gold-bright">
                    {e.name}
                  </h3>
                  {e.objective && (
                    <p className="mt-1.5 line-clamp-2 text-xs leading-snug text-gold/80">
                      Objetivo: {e.objective}
                    </p>
                  )}
                  <dl className="mt-3 space-y-1.5 text-xs text-ink-muted">
                    <Row k="In scope" v={`${e.roe.in_scope.length} alvo(s)`} />
                    <Row k="Janela" v={e.roe.window ?? "nao definida"} />
                    <Row k="Autorizado" v={e.roe.authorized_by ?? "—"} />
                  </dl>
                </Link>
                <button
                  onClick={(ev) => {
                    ev.preventDefault();
                    ev.stopPropagation();
                    void remove(e);
                  }}
                  className="absolute right-3.5 top-3.5 z-10 rounded-md p-1 text-ink-faint opacity-0 transition hover:bg-sev-critical/10 hover:text-sev-critical focus:opacity-100 group-hover:opacity-100"
                  title="Excluir engajamento"
                  aria-label={`Excluir engajamento ${e.name}`}
                >
                  <svg viewBox="0 0 24 24" className="h-4 w-4" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
                    <path d="M3 6h18M8 6V4h8v2m1 0-1 14H7L6 6" />
                    <path d="M10 11v5M14 11v5" />
                  </svg>
                </button>
              </div>
            ))}
          </div>
        )}
      </div>

      {showNew && (
        <NewEngagement
          onCancel={() => setShowNew(false)}
          onCreated={(created) => {
            setEngagements((prev) => [created, ...(prev ?? [])]);
            setShowNew(false);
          }}
        />
      )}
    </div>
  );
}

function Row({ k, v }: { k: string; v: string }) {
  return (
    <div className="flex items-center justify-between gap-3">
      <dt className="text-ink-faint">{k}</dt>
      <dd className="truncate font-mono text-ink-muted">{v}</dd>
    </div>
  );
}
