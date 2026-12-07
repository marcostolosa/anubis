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

// Tracks das colunas da lista: cabecalho e linhas usam a MESMA grade, para alinhar.
// No mobile vira empilhado (bloco); a partir de lg assume as colunas. minmax(0,...)
// em cada track de meta garante que o conteudo trunca dentro da coluna (nao invade a
// vizinha). A coluna Engajamento (1fr) cresce e deixa o Objetivo quebrar linha.
const LIST_COLS =
  "lg:grid lg:grid-cols-[96px_minmax(0,1fr)_minmax(0,88px)_minmax(0,132px)_minmax(0,176px)_minmax(0,132px)] lg:gap-x-5 lg:gap-y-0";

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
  const [expandOnPivot, setExpandOnPivot] = useState(true);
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
      expand_on_pivot: expandOnPivot,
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
          <PivotToggle checked={expandOnPivot} onChange={setExpandOnPivot} />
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

// Decisao do analista na criacao/edicao do engajamento: expandir o escopo por pivot.
// Fica explicito no fluxo para o motor nao perguntar de novo durante o scan.
export function PivotToggle({
  checked,
  onChange,
}: {
  checked: boolean;
  onChange: (value: boolean) => void;
}) {
  return (
    <label className="flex cursor-pointer items-start gap-3 rounded-lg border border-line bg-white/[0.02] p-3.5 transition hover:border-line-strong">
      <input
        type="checkbox"
        checked={checked}
        onChange={(e) => onChange(e.target.checked)}
        className="mt-0.5 h-4 w-4 shrink-0 accent-gold-bright"
      />
      <span className="min-w-0">
        <span className="block text-sm font-medium text-ink">Expandir escopo por pivot</span>
        <span className="mt-1 block text-xs leading-snug text-ink-muted">
          Autoriza, ja aqui, que um host interno RFC1918 pivotado a partir do alvo entre no escopo
          em runtime (kill chain). Assim o motor nao precisa perguntar durante o scan. O floor
          anti-SSRF e o out of scope continuam absolutos.
        </span>
      </span>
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
          <div className="panel overflow-hidden p-0">
            {/* Cabecalho das colunas (desktop). As mesmas tracks valem para cada linha. */}
            <div className={`hidden border-b border-line px-4 pb-2.5 pt-3 pr-12 ${LIST_COLS}`}>
              <span className="label">Cliente</span>
              <span className="label">Engajamento</span>
              <span className="label lg:text-right">In scope</span>
              <span className="label">Janela</span>
              <span className="label">Autorizado</span>
              <span className="label lg:text-right">Criado</span>
            </div>
            <ul className="divide-y divide-line">
              {engagements.map((e) => (
                <li key={e.id} className="group relative">
                  <Link
                    to={`/engagements/${e.id}`}
                    className={`block px-4 py-3.5 pr-12 transition hover:bg-white/[0.03] ${LIST_COLS} lg:items-start lg:py-3.5`}
                  >
                    {/* Cliente (+ data no mobile) */}
                    <div className="mb-2 flex items-center gap-2 lg:mb-0 lg:pt-0.5">
                      <span className="chip">{e.roe.client || "cliente"}</span>
                      <span className="font-mono text-[11px] text-ink-faint lg:hidden">
                        {formatDate(e.created_at)}
                      </span>
                    </div>
                    {/* Engajamento + objetivo (o objetivo quebra linha, nao trunca) */}
                    <div className="min-w-0">
                      <h3 className="text-sm font-semibold text-ink transition-colors group-hover:text-gold-bright">
                        {e.name}
                      </h3>
                      {e.objective && (
                        <p className="mt-1 max-w-prose whitespace-pre-line break-words text-xs leading-relaxed text-gold/70">
                          <span className="text-ink-faint">Objetivo: </span>
                          {e.objective}
                        </p>
                      )}
                    </div>
                    <MetaCell label="In scope" value={`${e.roe.in_scope.length} alvo(s)`} alignEnd />
                    <MetaCell label="Janela" value={e.roe.window ?? "nao definida"} />
                    <MetaCell label="Autorizado" value={e.roe.authorized_by ?? "—"} />
                    <div className="mt-1 hidden whitespace-nowrap font-mono text-[11px] text-ink-faint lg:mt-0 lg:block lg:pt-0.5 lg:text-right">
                      {formatDate(e.created_at)}
                    </div>
                  </Link>
                  <button
                    onClick={(ev) => {
                      ev.preventDefault();
                      ev.stopPropagation();
                      void remove(e);
                    }}
                    className="absolute right-3 top-3 rounded-md p-1.5 text-ink-faint opacity-0 transition hover:bg-sev-critical/10 hover:text-sev-critical focus:opacity-100 group-hover:opacity-100 lg:top-1/2 lg:-translate-y-1/2"
                    title="Excluir engajamento"
                    aria-label={`Excluir engajamento ${e.name}`}
                  >
                    <svg viewBox="0 0 24 24" className="h-4 w-4" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
                      <path d="M3 6h18M8 6V4h8v2m1 0-1 14H7L6 6" />
                      <path d="M10 11v5M14 11v5" />
                    </svg>
                  </button>
                </li>
              ))}
            </ul>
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

// Celula de meta: no mobile mostra "rotulo valor" (o cabecalho fica escondido);
// a partir de lg mostra so o valor, alinhado na coluna sob o cabecalho. min-w-0 +
// block truncate garantem que um valor longo (ex.: nome do autorizador) corta com
// reticencias DENTRO da coluna, sem invadir a data ao lado; o title mostra o inteiro.
function MetaCell({ label, value, alignEnd }: { label: string; value: string; alignEnd?: boolean }) {
  return (
    <div
      className={`mt-1 flex min-w-0 items-baseline justify-between gap-3 text-xs lg:mt-0 lg:block lg:pt-0.5 ${
        alignEnd ? "lg:text-right" : ""
      }`}
    >
      <span className="shrink-0 text-ink-faint lg:hidden">{label}</span>
      <span
        className={`block min-w-0 break-words text-right font-mono text-ink-muted lg:truncate ${
          alignEnd ? "lg:text-right" : "lg:text-left"
        }`}
        title={value}
      >
        {value}
      </span>
    </div>
  );
}
