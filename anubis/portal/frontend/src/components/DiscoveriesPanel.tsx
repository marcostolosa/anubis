import { useEffect, useMemo, useState } from "react";
import {
  Boxes,
  Check,
  ChevronDown,
  Copy,
  Globe,
  KeyRound,
  Network,
  Radar,
  Search,
  Server,
  StickyNote,
} from "lucide-react";

import { api } from "../api";
import type { AssetDiscovery, Discoveries } from "../types";
import { Markdown } from "./Markdown";

type Icon = typeof Server;

interface KindMeta {
  icon: Icon;
  label: string;
  short: string;
  dot: string;
  text: string;
  accent: string;
  sensitive?: boolean;
}

const KIND_META: Record<string, KindMeta> = {
  host: { icon: Server, label: "Hosts", short: "Hosts", dot: "bg-cyan", text: "text-cyan", accent: "border-l-cyan/60" },
  endpoint: { icon: Globe, label: "Endpoints", short: "Endpoints", dot: "bg-blue-400", text: "text-blue-400", accent: "border-l-blue-400/60" },
  service: { icon: Network, label: "Serviços", short: "Serviços", dot: "bg-emerald-400", text: "text-emerald-400", accent: "border-l-emerald-400/60" },
  port: { icon: Network, label: "Portas", short: "Portas", dot: "bg-emerald-400", text: "text-emerald-400", accent: "border-l-emerald-400/60" },
  domain: { icon: Globe, label: "Domínios / DNS", short: "Domínios", dot: "bg-blue-400", text: "text-blue-400", accent: "border-l-blue-400/60" },
  credential: { icon: KeyRound, label: "Credenciais", short: "Credenciais", dot: "bg-amber-400", text: "text-amber-400", accent: "border-l-amber-400/70", sensitive: true },
};
const FALLBACK: KindMeta = { icon: Boxes, label: "Outros", short: "Outros", dot: "bg-ink-faint", text: "text-ink-muted", accent: "border-l-line" };

function metaFor(kind: string): KindMeta {
  return KIND_META[kind] ?? { ...FALLBACK, label: kind || "Outros", short: kind || "Outros" };
}

/** Copia para a area de transferencia com feedback efemero. */
function useCopy() {
  const [copied, setCopied] = useState<string | null>(null);
  async function copy(value: string) {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(value);
      window.setTimeout(() => setCopied((c) => (c === value ? null : c)), 1100);
    } catch {
      /* clipboard indisponivel: ignora */
    }
  }
  return { copied, copy };
}

function AssetRow({
  a,
  copied,
  onCopy,
}: {
  a: AssetDiscovery;
  copied: string | null;
  onCopy: (v: string) => void;
}) {
  const attrs = Object.entries(a.attributes).filter(([k]) => k !== "seed");
  const isCopied = copied === a.value;
  return (
    <button
      type="button"
      onClick={() => onCopy(a.value)}
      title="Clique para copiar"
      className="group flex w-full items-start justify-between gap-3 border-b border-line/40 px-3 py-1.5 text-left transition last:border-0 hover:bg-surface-raised/60"
    >
      <span className="flex min-w-0 items-center gap-2">
        <span className="min-w-0 break-all font-mono text-[12.5px] leading-snug text-ink">{a.value}</span>
        {isCopied ? (
          <Check className="h-3 w-3 shrink-0 text-ok" />
        ) : (
          <Copy className="h-3 w-3 shrink-0 text-ink-faint opacity-0 transition group-hover:opacity-100" />
        )}
      </span>
      {attrs.length > 0 && (
        <span className="flex shrink-0 flex-wrap justify-end gap-1">
          {attrs.map(([k, v]) => (
            <span
              key={k}
              className="rounded border border-line bg-base/60 px-1.5 py-0.5 font-mono text-[10px] text-ink-faint"
            >
              <span className="text-ink-muted">{k}</span> {v}
            </span>
          ))}
        </span>
      )}
    </button>
  );
}

function AssetGroup({
  kind,
  list,
  copied,
  onCopy,
}: {
  kind: string;
  list: AssetDiscovery[];
  copied: string | null;
  onCopy: (v: string) => void;
}) {
  const meta = metaFor(kind);
  const IconC = meta.icon;
  return (
    <div>
      <div className="mb-1 flex items-center gap-1.5 font-mono">
        <IconC className={`h-3.5 w-3.5 ${meta.text}`} />
        <span className={`text-[10.5px] font-bold uppercase tracking-[0.12em] ${meta.text}`}>{meta.label}</span>
        <span className="text-[10.5px] text-ink-faint">[{list.length}]</span>
        {meta.sensitive && (
          <span className="rounded-full border border-amber-400/40 px-1.5 text-[9px] font-medium uppercase tracking-wide text-amber-400">
            sensível
          </span>
        )}
      </div>
      <div className={`overflow-hidden rounded-md border border-line border-l-2 bg-surface/40 ${meta.accent}`}>
        {list.map((a, i) => (
          <AssetRow key={`${a.value}-${i}`} a={a} copied={copied} onCopy={onCopy} />
        ))}
      </div>
    </div>
  );
}

/** Nota do agente: entrada compacta e colapsavel (nao uma parede de texto). */
function NoteEntry({ text }: { text: string }) {
  const [open, setOpen] = useState(false);
  const long = text.length > 180 || text.includes("\n");
  return (
    <li className="overflow-hidden rounded-md border border-line border-l-2 border-l-amber-400/50 bg-surface/40">
      <div className={`px-3 py-2 text-[13px] leading-relaxed ${open || !long ? "" : "line-clamp-3"}`}>
        <Markdown text={text} />
      </div>
      {long && (
        <button
          type="button"
          onClick={() => setOpen((v) => !v)}
          className="flex w-full items-center gap-1 border-t border-line/40 px-3 py-1 text-[11px] text-ink-faint transition hover:bg-surface-raised/50 hover:text-ink-muted"
        >
          <ChevronDown className={`h-3 w-3 transition ${open ? "rotate-180" : ""}`} />
          {open ? "menos" : "ver mais"}
        </button>
      )}
    </li>
  );
}

type Tab = "all" | string;

export function DiscoveriesPanel({ scanId, live }: { scanId: string; live: boolean }) {
  const [data, setData] = useState<Discoveries | null>(null);
  const [stale, setStale] = useState(false);
  const [tab, setTab] = useState<Tab>("all");
  const [q, setQ] = useState("");
  const { copied, copy } = useCopy();

  // O-008: falha de atualizacao nao e mais silenciosa (vira indicador) nem derruba o
  // painel; mantem o ultimo estado e reagenda com backoff.
  useEffect(() => {
    let active = true;
    let timer = 0;
    let delay = 2500;
    async function tick() {
      try {
        const d = await api.getDiscoveries(scanId);
        if (!active) return;
        setData(d);
        setStale(false);
        delay = 2500;
      } catch {
        if (active) {
          setStale(true);
          delay = Math.min(delay * 2, 15000);
        }
      }
      if (active && live) timer = window.setTimeout(tick, delay);
    }
    void tick();
    return () => {
      active = false;
      window.clearTimeout(timer);
    };
  }, [scanId, live]);

  const assets = useMemo(() => data?.assets ?? [], [data]);
  const notes = data?.notes ?? [];

  // Agrupa por tipo, maior grupo primeiro.
  const groupList = useMemo(() => {
    const groups = new Map<string, AssetDiscovery[]>();
    for (const a of assets) {
      const list = groups.get(a.kind) ?? [];
      list.push(a);
      groups.set(a.kind, list);
    }
    return [...groups.entries()].sort((a, b) => b[1].length - a[1].length);
  }, [assets]);

  // Filtro por busca (valor + atributos).
  const needle = q.trim().toLowerCase();
  const matches = (a: AssetDiscovery) =>
    !needle ||
    a.value.toLowerCase().includes(needle) ||
    Object.entries(a.attributes).some(([k, v]) => `${k} ${v}`.toLowerCase().includes(needle));

  const visibleGroups = groupList
    .filter(([kind]) => tab === "all" || tab === kind)
    .map(([kind, list]) => [kind, list.filter(matches)] as const)
    .filter(([, list]) => list.length > 0);

  const showNotes = (tab === "all" || tab === "notes") && notes.length > 0;
  const bodyEmpty = visibleGroups.length === 0 && !showNotes;
  const total = assets.length + notes.length;

  return (
    <section className="panel flex flex-col overflow-hidden p-0">
      <header className="flex items-center gap-2 border-b border-line px-4 py-2.5">
        <Radar className="h-4 w-4 text-gold" />
        <h3 className="label">Descobertas</h3>
        {stale && (
          <span className="text-[10px] text-sev-high" title="falha ao atualizar; tentando de novo">
            reconectando
          </span>
        )}
        <span
          className={`chip ml-auto font-mono text-[10px] ${live ? "border-cyan/40 text-cyan" : ""}`}
          title="superfície de ataque mapeada"
        >
          {live && <span className="h-1.5 w-1.5 rounded-full bg-current animate-pulse-soft" />}
          {total} itens
        </span>
      </header>

      {/* Filtros segmentados por tipo + notas, com contagem. */}
      {(groupList.length > 0 || notes.length > 0) && (
        <div className="flex gap-1 overflow-x-auto border-b border-line bg-base/30 px-2 py-1.5">
          <TabChip active={tab === "all"} onClick={() => setTab("all")} label="Tudo" n={total} />
          {groupList.map(([kind, list]) => {
            const meta = metaFor(kind);
            return (
              <TabChip
                key={kind}
                active={tab === kind}
                onClick={() => setTab(kind)}
                label={meta.short}
                n={list.length}
                dot={meta.dot}
              />
            );
          })}
          {notes.length > 0 && (
            <TabChip
              active={tab === "notes"}
              onClick={() => setTab("notes")}
              label="Notas"
              n={notes.length}
              dot="bg-amber-400"
            />
          )}
        </div>
      )}

      {/* Busca sobre assets. */}
      {assets.length > 6 && tab !== "notes" && (
        <div className="relative border-b border-line px-3 py-2">
          <Search className="pointer-events-none absolute left-5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-ink-faint" />
          <input
            value={q}
            onChange={(e) => setQ(e.target.value)}
            placeholder="filtrar host, porta, serviço..."
            className="field py-1.5 pl-7 text-xs"
          />
        </div>
      )}

      <div className="max-h-[44vh] min-h-[160px] space-y-4 overflow-y-auto px-4 py-3">
        {bodyEmpty ? (
          <p className="pt-2 text-sm text-ink-faint">
            {total === 0
              ? live
                ? "Aguardando recon dos agentes (portas, hosts, serviços)..."
                : "Nada descoberto neste run."
              : needle
                ? "Nenhum item casa com o filtro."
                : "Sem itens nesta aba."}
          </p>
        ) : (
          <>
            {visibleGroups.map(([kind, list]) => (
              <AssetGroup key={kind} kind={kind} list={list} copied={copied} onCopy={copy} />
            ))}

            {showNotes && (
              <div>
                <div className="mb-1 flex items-center gap-1.5">
                  <StickyNote className="h-3.5 w-3.5 text-amber-400" />
                  <span className="text-[11px] font-semibold uppercase tracking-wide text-amber-400">
                    Notas do agente
                  </span>
                  <span className="font-mono text-[11px] text-ink-faint">{notes.length}</span>
                </div>
                <ul className="space-y-1.5">
                  {notes.map((n, i) => (
                    <NoteEntry key={i} text={n} />
                  ))}
                </ul>
              </div>
            )}
          </>
        )}
      </div>
    </section>
  );
}

function TabChip({
  active,
  onClick,
  label,
  n,
  dot,
}: {
  active: boolean;
  onClick: () => void;
  label: string;
  n: number;
  dot?: string;
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      className={`flex shrink-0 items-center gap-1.5 rounded-full px-2.5 py-1 text-[11px] font-medium transition ${
        active
          ? "bg-surface-overlay text-ink ring-1 ring-line-strong"
          : "text-ink-muted hover:bg-surface-raised/60 hover:text-ink"
      }`}
    >
      {dot && <span className={`h-1.5 w-1.5 rounded-full ${dot}`} />}
      {label}
      <span className={`font-mono ${active ? "text-ink" : "text-ink-faint"}`}>{n}</span>
    </button>
  );
}
