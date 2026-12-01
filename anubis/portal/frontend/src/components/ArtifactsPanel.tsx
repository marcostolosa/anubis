import { useEffect, useMemo, useState } from "react";
import { Camera, Check, ChevronLeft, ChevronRight, Copy, Globe, Network, X } from "lucide-react";

import { api, fetchArtifactBlobUrl } from "../api";
import type { Artifacts, FlowDetail, FlowList, FlowSummary } from "../types";

/** Host e path de uma URL (com fallback robusto se nao parsear). */
function hostOf(url: string): string {
  try {
    return new URL(url).host || "(sem host)";
  } catch {
    const m = url.replace(/^[a-z]+:\/\//i, "").split(/[/?#]/)[0];
    return m || "(sem host)";
  }
}
function pathOf(url: string): string {
  try {
    return new URL(url).pathname || "/";
  } catch {
    const rest = url.replace(/^[a-z]+:\/\//i, "");
    const slash = rest.indexOf("/");
    return slash >= 0 ? rest.slice(slash).split(/[?#]/)[0] || "/" : "/";
  }
}

function human(bytes: number): string {
  if (bytes >= 1024 * 1024) return `${(bytes / 1024 / 1024).toFixed(1)} MB`;
  if (bytes >= 1024) return `${(bytes / 1024).toFixed(0)} KB`;
  return `${bytes} B`;
}

function methodClass(method: string): string {
  const m = method.toUpperCase();
  if (m === "GET" || m === "HEAD") return "text-cyan";
  if (m === "POST" || m === "PUT" || m === "PATCH") return "text-gold";
  if (m === "DELETE") return "text-sev-high";
  return "text-ink-muted";
}

function statusClass(status: number | null): string {
  if (status === null) return "text-ink-faint";
  if (status >= 500) return "text-sev-critical";
  if (status >= 400) return "text-sev-high";
  if (status >= 300) return "text-ink-muted";
  return "text-ok";
}

/** Monta o texto HTTP cru (linha + headers + corpo), estilo Repeater. */
function rawRequest(d: FlowDetail): string {
  const r = d.request;
  let path = r.url;
  try {
    const u = new URL(r.url);
    path = u.pathname + u.search;
  } catch {
    /* mantem a url inteira se nao parsear */
  }
  const head = `${r.method} ${path} ${r.http_version || "HTTP/1.1"}`;
  const headers = r.headers.map(([k, v]) => `${k}: ${v}`).join("\n");
  return [head, headers, "", r.body].join("\n").trimEnd();
}

function rawResponse(d: FlowDetail): string {
  if (!d.response) return "(sem resposta capturada)";
  const r = d.response;
  const head = `HTTP/1.1 ${r.status} ${r.reason}`.trimEnd();
  const headers = r.headers.map(([k, v]) => `${k}: ${v}`).join("\n");
  return [head, headers, "", r.body].join("\n").trimEnd();
}

function CopyBtn({ text }: { text: string }) {
  const [done, setDone] = useState(false);
  return (
    <button
      type="button"
      onClick={() => {
        navigator.clipboard?.writeText(text).then(
          () => {
            setDone(true);
            window.setTimeout(() => setDone(false), 1200);
          },
          () => {},
        );
      }}
      className="btn-quiet flex items-center gap-1 px-1.5 py-0.5 text-[10px]"
      title="Copiar"
    >
      {done ? <Check className="h-3 w-3 text-ok" /> : <Copy className="h-3 w-3" />}
      {done ? "copiado" : "copiar"}
    </button>
  );
}

/** Lightbox na propria tela (nao abre aba nova). Navega entre os prints com as
 *  setas ‹ › (ou as teclas ←/→), sem precisar fechar e reabrir cada um. */
function Lightbox({
  scanId,
  name,
  names,
  onNavigate,
  onClose,
}: {
  scanId: string;
  name: string;
  names: string[];
  onNavigate: (name: string) => void;
  onClose: () => void;
}) {
  const [url, setUrl] = useState<string | null>(null);
  const idx = names.indexOf(name);
  const prev = idx > 0 ? names[idx - 1] : null;
  const next = idx >= 0 && idx < names.length - 1 ? names[idx + 1] : null;
  useEffect(() => {
    let obj: string | null = null;
    let dead = false;
    fetchArtifactBlobUrl(scanId, name)
      .then((u) => {
        if (dead) {
          URL.revokeObjectURL(u);
          return;
        }
        obj = u;
        setUrl(u);
      })
      .catch(() => {});
    return () => {
      dead = true;
      if (obj) URL.revokeObjectURL(obj);
    };
  }, [scanId, name]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
      else if (e.key === "ArrowLeft" && prev) onNavigate(prev);
      else if (e.key === "ArrowRight" && next) onNavigate(next);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose, onNavigate, prev, next]);

  return (
    <div
      className="fixed inset-0 z-50 flex flex-col items-center justify-center bg-black/85 p-6 backdrop-blur-sm"
      onClick={onClose}
    >
      <div className="mb-2 flex w-full max-w-5xl items-center justify-between">
        <span className="truncate font-mono text-xs text-ink-muted">{name}</span>
        <div className="flex items-center gap-2">
          {names.length > 1 && (
            <span className="font-mono text-[11px] text-ink-faint">
              {idx + 1} / {names.length}
            </span>
          )}
          <button type="button" onClick={onClose} className="btn-quiet p-1.5" aria-label="Fechar">
            <X className="h-4 w-4" />
          </button>
        </div>
      </div>
      {prev && (
        <button
          type="button"
          onClick={(e) => {
            e.stopPropagation();
            onNavigate(prev);
          }}
          className="btn-quiet absolute left-3 top-1/2 -translate-y-1/2 rounded-full p-2"
          aria-label="Print anterior"
        >
          <ChevronLeft className="h-6 w-6" />
        </button>
      )}
      {next && (
        <button
          type="button"
          onClick={(e) => {
            e.stopPropagation();
            onNavigate(next);
          }}
          className="btn-quiet absolute right-3 top-1/2 -translate-y-1/2 rounded-full p-2"
          aria-label="Proximo print"
        >
          <ChevronRight className="h-6 w-6" />
        </button>
      )}
      {url ? (
        <img
          src={url}
          alt={name}
          onClick={(e) => e.stopPropagation()}
          className="max-h-[82vh] max-w-full rounded-lg border border-line-strong object-contain shadow-panel"
        />
      ) : (
        <div className="h-64 w-full max-w-5xl animate-pulse rounded-lg bg-surface-raised" />
      )}
    </div>
  );
}

function Thumb({
  scanId,
  name,
  onOpen,
}: {
  scanId: string;
  name: string;
  onOpen: () => void;
}) {
  const [url, setUrl] = useState<string | null>(null);
  useEffect(() => {
    let obj: string | null = null;
    let dead = false;
    fetchArtifactBlobUrl(scanId, name)
      .then((u) => {
        if (dead) {
          URL.revokeObjectURL(u);
          return;
        }
        obj = u;
        setUrl(u);
      })
      .catch(() => {});
    return () => {
      dead = true;
      if (obj) URL.revokeObjectURL(obj);
    };
  }, [scanId, name]);

  return (
    <button
      type="button"
      onClick={onOpen}
      title={name}
      className="group relative aspect-video overflow-hidden rounded-md border border-line bg-surface-raised transition hover:border-gold/50"
    >
      {url ? (
        <img src={url} alt={name} className="h-full w-full object-cover transition group-hover:scale-105" />
      ) : (
        <div className="h-full w-full animate-pulse" />
      )}
      <span className="absolute inset-x-0 bottom-0 truncate bg-gradient-to-t from-black/80 to-transparent px-1.5 pb-1 pt-4 text-left font-mono text-[9px] text-ink-muted">
        {name}
      </span>
    </button>
  );
}

function RepeaterDrawer({
  scanId,
  flow,
  onClose,
}: {
  scanId: string;
  flow: FlowSummary;
  onClose: () => void;
}) {
  const [detail, setDetail] = useState<FlowDetail | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    setDetail(null);
    setError(null);
    api
      .getFlowDetail(scanId, flow.index)
      .then((d) => active && setDetail(d))
      .catch(() => active && setError("falha ao carregar o detalhe"));
    return () => {
      active = false;
    };
  }, [scanId, flow.index]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);

  const reqText = detail ? rawRequest(detail) : "";
  const respText = detail ? rawResponse(detail) : "";

  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-black/60 backdrop-blur-sm" onClick={onClose}>
      <div
        className="flex h-full w-full max-w-4xl animate-fade-up flex-col border-l border-line bg-surface shadow-panel"
        onClick={(e) => e.stopPropagation()}
      >
        <header className="flex items-center gap-2 border-b border-line px-4 py-2.5">
          <Network className="h-4 w-4 text-gold" />
          <span className={`font-mono text-xs font-semibold ${methodClass(flow.method)}`}>
            {flow.method}
          </span>
          <span className={`font-mono text-xs ${statusClass(flow.status)}`}>{flow.status ?? "—"}</span>
          <span className="min-w-0 flex-1 truncate font-mono text-xs text-ink-muted">{flow.url}</span>
          <button type="button" onClick={onClose} className="btn-quiet p-1" aria-label="Fechar">
            <X className="h-4 w-4" />
          </button>
        </header>

        {error && <p className="p-4 text-sm text-sev-critical">{error}</p>}
        {!detail && !error && <p className="p-4 text-sm text-ink-muted">Carregando...</p>}

        {detail && (
          <div className="grid min-h-0 flex-1 grid-rows-2 lg:grid-cols-2 lg:grid-rows-1">
            <section className="flex min-h-0 flex-col border-b border-line lg:border-b-0 lg:border-r">
              <div className="flex items-center justify-between border-b border-line/60 px-3 py-1.5">
                <span className="label text-cyan/80">Request</span>
                <CopyBtn text={reqText} />
              </div>
              <pre className="flex-1 overflow-auto whitespace-pre-wrap break-words bg-base/50 p-3 font-mono text-[11px] leading-relaxed text-ink-muted">
                {reqText}
              </pre>
            </section>
            <section className="flex min-h-0 flex-col">
              <div className="flex items-center justify-between border-b border-line/60 px-3 py-1.5">
                <span className="label text-gold/80">Response</span>
                {detail.response && <CopyBtn text={respText} />}
              </div>
              <pre className="flex-1 overflow-auto whitespace-pre-wrap break-words bg-base/50 p-3 font-mono text-[11px] leading-relaxed text-ink-muted">
                {respText}
              </pre>
            </section>
          </div>
        )}
      </div>
    </div>
  );
}

function queryOf(url: string): string {
  try {
    return new URL(url).search;
  } catch {
    const i = url.indexOf("?");
    return i >= 0 ? url.slice(i) : "";
  }
}

/** TLDs de lab (HTB/THM/...): um vhost desses pertence ao alvo do engajamento. */
const LAB_TLD = /\.(htb|thm|local|lan|box|vh|internal|corp|intranet|localdomain)$/i;
/** Infra de toolchain/OSINT: nunca conta como "do alvo" no filtro. */
const INFRA_HOSTS = new Set([
  "github.com",
  "raw.githubusercontent.com",
  "objects.githubusercontent.com",
  "codeload.github.com",
  "api.github.com",
  "pypi.org",
  "files.pythonhosted.org",
  "registry.npmjs.org",
  "crt.sh",
  "nvd.nist.gov",
  "services.nvd.nist.gov",
  "api.pdcp.io",
  "cloud.projectdiscovery.io",
  "templates.nuclei.sh",
]);

/** Dominio base (ultimos 2 rotulos): api.htb-airport.htb -> htb-airport.htb. */
function baseDomain(host: string): string {
  const h = host.split(":")[0];
  const parts = h.split(".").filter(Boolean);
  return parts.length <= 2 ? h : parts.slice(-2).join(".");
}

/** O host da request pertence ao alvo (IP do alvo, vhost de lab, ou mesmo dominio base)? */
function isTargetHost(host: string, targetHost: string): boolean {
  const h = host.split(":")[0].toLowerCase();
  const t = targetHost.split(":")[0].toLowerCase();
  if (!h || INFRA_HOSTS.has(h)) return false;
  if (h === t) return true;
  if (LAB_TLD.test(h)) return true; // vhost de lab (api.alvo.htb) descoberto do alvo
  if (t && t.includes(".") && !/^\d+\.\d+\.\d+\.\d+$/.test(t)) {
    return baseDomain(h) === baseDomain(t); // mesmo dominio base do alvo
  }
  return false;
}

// "ok" = 2xx-3xx (padrao, sucesso+redirect); "all" = TUDO, inclui 4xx/5xx e
// requests sem resposta (alvo recusou/timeout) - essencial para ver as tentativas
// ao alvo que nao voltaram 2xx.
type StatusFilter = "ok" | "2xx" | "3xx" | "all";

/** Folha da arvore: uma request (metodo + status + query + tamanho). */
function FlowRow({
  flow,
  clickable,
  onOpen,
}: {
  flow: FlowSummary;
  clickable: boolean;
  onOpen: () => void;
}) {
  const q = queryOf(flow.url);
  return (
    <button
      type="button"
      disabled={!clickable}
      onClick={onOpen}
      title={flow.url}
      className={`flex w-full items-center gap-2 border-b border-line/40 py-1 pl-9 pr-2.5 text-left font-mono text-[11px] last:border-0 ${
        clickable ? "hover:bg-surface-raised" : "cursor-default"
      }`}
    >
      <span className={`w-12 shrink-0 font-semibold ${methodClass(flow.method)}`}>{flow.method}</span>
      <span className={`w-9 shrink-0 tabular-nums ${statusClass(flow.status)}`}>{flow.status ?? "—"}</span>
      <span className="min-w-0 flex-1 truncate text-ink-faint">{q || "·"}</span>
      <span className="shrink-0 text-ink-faint">{human(flow.resp_len)}</span>
    </button>
  );
}

/** Historico HTTP em arvore: dominio -> endpoint -> requests (em ordem cronologica). */
function FlowTree({
  flows,
  clickable,
  onOpen,
}: {
  flows: FlowSummary[];
  clickable: boolean;
  onOpen: (f: FlowSummary) => void;
}) {
  // Dominio aberto por padrao; endpoint colapsado (operador expande o que quiser).
  const [closedHosts, setClosedHosts] = useState<Set<string>>(new Set());
  const [openPaths, setOpenPaths] = useState<Set<string>>(new Set());

  const groups = useMemo(() => {
    const m = new Map<string, Map<string, FlowSummary[]>>();
    for (const f of flows) {
      const h = hostOf(f.url);
      const p = pathOf(f.url);
      if (!m.has(h)) m.set(h, new Map());
      const pm = m.get(h)!;
      if (!pm.has(p)) pm.set(p, []);
      pm.get(p)!.push(f); // ordem cronologica (backend ja entrega assim)
    }
    return m;
  }, [flows]);

  const toggle = (set: Set<string>, key: string, setter: (s: Set<string>) => void) => {
    const next = new Set(set);
    if (next.has(key)) next.delete(key);
    else next.add(key);
    setter(next);
  };

  return (
    <div className="max-h-96 overflow-auto rounded-md border border-line bg-base/40">
      {[...groups.entries()].map(([host, paths]) => {
        const hostClosed = closedHosts.has(host);
        const hostTotal = [...paths.values()].reduce((n, l) => n + l.length, 0);
        return (
          <div key={host} className="border-b border-line/60 last:border-0">
            <button
              type="button"
              onClick={() => toggle(closedHosts, host, setClosedHosts)}
              className="flex w-full items-center gap-1.5 px-2 py-1.5 text-left hover:bg-surface-raised/50"
            >
              <ChevronRight className={`h-3 w-3 shrink-0 text-ink-faint transition ${hostClosed ? "" : "rotate-90"}`} />
              <Globe className="h-3.5 w-3.5 shrink-0 text-cyan" />
              <span className="min-w-0 flex-1 truncate font-mono text-[12px] font-semibold text-ink">{host}</span>
              <span className="shrink-0 font-mono text-[10px] text-ink-faint">
                {paths.size} endpoints · {hostTotal} reqs
              </span>
            </button>
            {!hostClosed &&
              [...paths.entries()].map(([path, list]) => {
                const key = `${host}${path}`;
                const open = openPaths.has(key);
                return (
                  <div key={key}>
                    <button
                      type="button"
                      onClick={() => toggle(openPaths, key, setOpenPaths)}
                      className="flex w-full items-center gap-1.5 py-1 pl-5 pr-2 text-left hover:bg-surface-raised/40"
                    >
                      <ChevronRight className={`h-3 w-3 shrink-0 text-ink-faint transition ${open ? "rotate-90" : ""}`} />
                      <span className="min-w-0 flex-1 truncate font-mono text-[11.5px] text-ink-muted">{path}</span>
                      <span className="shrink-0 rounded-full bg-surface px-1.5 font-mono text-[10px] text-ink-faint">
                        {list.length}
                      </span>
                    </button>
                    {open &&
                      list.map((f) => (
                        <FlowRow key={f.index} flow={f} clickable={clickable} onOpen={() => onOpen(f)} />
                      ))}
                  </div>
                );
              })}
          </div>
        );
      })}
    </div>
  );
}

export function ArtifactsPanel({
  scanId,
  live,
  target = "",
}: {
  scanId: string;
  live: boolean;
  target?: string;
}) {
  const [data, setData] = useState<Artifacts | null>(null);
  const [flows, setFlows] = useState<FlowList | null>(null);
  const [stale, setStale] = useState(false);
  const [openFlow, setOpenFlow] = useState<FlowSummary | null>(null);
  const [lightbox, setLightbox] = useState<string | null>(null);
  const [statusFilter, setStatusFilter] = useState<StatusFilter>("ok");
  const [onlyTarget, setOnlyTarget] = useState(false);
  const [shotPage, setShotPage] = useState(0);
  const targetHost = useMemo(() => hostOf(target), [target]);

  // O-008: falha de atualizacao vira indicador (nao silencio), mantem o ultimo
  // estado e reagenda com backoff; usa allSettled para nao descartar o que deu certo.
  useEffect(() => {
    let active = true;
    let timer = 0;
    let delay = 4000;
    async function tick() {
      const [a, f] = await Promise.allSettled([api.getArtifacts(scanId), api.getFlows(scanId)]);
      if (!active) return;
      let failed = false;
      if (a.status === "fulfilled") setData(a.value);
      else failed = true;
      if (f.status === "fulfilled") setFlows(f.value);
      else failed = true;
      setStale(failed);
      delay = failed ? Math.min(delay * 2, 15000) : 4000;
      if (active && live) timer = window.setTimeout(tick, delay);
    }
    void tick();
    return () => {
      active = false;
      window.clearTimeout(timer);
    };
  }, [scanId, live]);

  const shots = data?.screenshots ?? [];
  // Paginacao dos prints: no maximo 5 fileiras (4 colunas = 20 por pagina) para nao
  // poluir a tela; o resto vai pras proximas paginas. O lightbox ainda navega por TODOS.
  const SHOTS_PER_PAGE = 20;
  const shotPages = Math.max(1, Math.ceil(shots.length / SHOTS_PER_PAGE));
  const curShotPage = Math.min(shotPage, shotPages - 1);
  const pagedShots = shots.slice(curShotPage * SHOTS_PER_PAGE, (curShotPage + 1) * SHOTS_PER_PAGE);
  const hasDetail = flows?.has_detail ?? false;
  const totalBytes = data?.flows.bytes ?? 0;
  const rawCount = flows?.flows?.length ?? 0;
  // Filtro por status: "ok" = 2xx-3xx (padrao), "2xx", "3xx", e "all" = TUDO
  // (inclui 4xx/5xx e requests SEM resposta - alvo recusou/timeout). O "all" e o
  // que deixa ver as tentativas ao alvo que nao voltaram 2xx. Depois o "so alvo"
  // (dominios/vhosts do alvo). Ordem cronologica (o backend ja entrega assim).
  const flowList = useMemo(() => {
    let out = flows?.flows ?? [];
    if (statusFilter === "ok") out = out.filter((f) => f.status != null && f.status >= 200 && f.status < 400);
    else if (statusFilter === "2xx") out = out.filter((f) => f.status != null && f.status >= 200 && f.status < 300);
    else if (statusFilter === "3xx") out = out.filter((f) => f.status != null && f.status >= 300 && f.status < 400);
    // "all": sem corte de status (mostra 4xx/5xx e sem-resposta tambem).
    if (onlyTarget && targetHost) out = out.filter((f) => isTargetHost(hostOf(f.url), targetHost));
    return out;
  }, [flows, statusFilter, onlyTarget, targetHost]);

  return (
    <section className="panel flex flex-col p-0">
      <header className="flex items-center gap-2 border-b border-line px-4 py-2.5">
        <Camera className="h-4 w-4 text-gold" />
        <h3 className="label">Artefatos</h3>
        {stale && (
          <span className="text-[10px] text-sev-high" title="falha ao atualizar; tentando de novo">
            reconectando
          </span>
        )}
        <span className="chip font-mono text-[10px]">{shots.length} prints</span>
        <span className="chip font-mono text-[10px]">{flowList.length} reqs</span>
      </header>

      <div className="space-y-4 p-3">
        <div>
          <p className="label mb-1.5 flex items-center gap-1.5">
            <Camera className="h-3.5 w-3.5 text-gold" /> Prints de PoC
          </p>
          {shots.length === 0 ? (
            <p className="px-1 text-xs text-ink-faint">
              Nenhum print ainda. Aparecem aqui quando um agente captura evidencia de um finding.
            </p>
          ) : (
            <>
              <div className="grid grid-cols-3 gap-1.5 sm:grid-cols-4">
                {pagedShots.map((s) => (
                  <Thumb key={s.name} scanId={scanId} name={s.name} onOpen={() => setLightbox(s.name)} />
                ))}
              </div>
              {shotPages > 1 && (
                <div className="mt-2 flex items-center justify-center gap-3">
                  <button
                    type="button"
                    onClick={() => setShotPage(Math.max(0, curShotPage - 1))}
                    disabled={curShotPage === 0}
                    className="btn-quiet rounded-full p-1 disabled:opacity-30"
                    aria-label="Prints anteriores"
                  >
                    <ChevronLeft className="h-4 w-4" />
                  </button>
                  <span className="font-mono text-[11px] text-ink-faint">
                    {curShotPage + 1} / {shotPages}
                  </span>
                  <button
                    type="button"
                    onClick={() => setShotPage(Math.min(shotPages - 1, curShotPage + 1))}
                    disabled={curShotPage >= shotPages - 1}
                    className="btn-quiet rounded-full p-1 disabled:opacity-30"
                    aria-label="Proximos prints"
                  >
                    <ChevronRight className="h-4 w-4" />
                  </button>
                </div>
              )}
            </>
          )}
        </div>

        <div>
          <div className="mb-1.5 flex flex-wrap items-center gap-2">
            <Network className="h-3.5 w-3.5 text-cyan" />
            <p className="label">Historico HTTP</p>
            <div className="flex items-center gap-1 rounded-md border border-line bg-base/40 p-0.5">
              {(["ok", "2xx", "3xx", "all"] as StatusFilter[]).map((s) => (
                <button
                  key={s}
                  type="button"
                  onClick={() => setStatusFilter(s)}
                  className={`rounded px-1.5 py-0.5 font-mono text-[10px] transition ${
                    statusFilter === s ? "bg-cyan/20 text-cyan" : "text-ink-faint hover:text-ink-muted"
                  }`}
                >
                  {s === "ok" ? "2xx-3xx" : s === "all" ? "tudo" : s}
                </button>
              ))}
            </div>
            <button
              type="button"
              onClick={() => setOnlyTarget((v) => !v)}
              title="Mostrar so requests para os dominios/vhosts do alvo"
              className={`rounded-md border px-1.5 py-0.5 font-mono text-[10px] transition ${
                onlyTarget
                  ? "border-gold/50 bg-gold/15 text-gold"
                  : "border-line text-ink-faint hover:text-ink-muted"
              }`}
            >
              so alvo
            </button>
            <span className="font-mono text-[10px] text-ink-faint">{human(totalBytes)}</span>
          </div>

          {flowList.length === 0 ? (
            rawCount > 0 && statusFilter !== "all" ? (
              <button
                type="button"
                onClick={() => setStatusFilter("all")}
                className="px-1 text-left text-xs text-ink-faint underline-offset-2 hover:text-ink-muted hover:underline"
              >
                Nenhuma resposta 2xx-3xx neste filtro. {rawCount} requisicao(oes) capturada(s) pelo proxy
                (ex.: o alvo recusou a conexao ou devolveu erro). Clique para ver em "tudo".
              </button>
            ) : (
              <p className="px-1 text-xs text-ink-faint">
                Nenhuma requisicao capturada ainda pelo proxy de evidencia.
              </p>
            )
          ) : (
            <FlowTree flows={flowList} clickable={hasDetail} onOpen={setOpenFlow} />
          )}
          {!hasDetail && flowList.length > 0 && (
            <p className="mt-1 px-1 text-[10px] text-ink-faint">
              Request/response completos disponiveis apos o run finalizar (captura com corpos).
            </p>
          )}
        </div>
      </div>

      {openFlow && <RepeaterDrawer scanId={scanId} flow={openFlow} onClose={() => setOpenFlow(null)} />}
      {lightbox && (
        <Lightbox
          scanId={scanId}
          name={lightbox}
          names={shots.map((s) => s.name)}
          onNavigate={setLightbox}
          onClose={() => setLightbox(null)}
        />
      )}
    </section>
  );
}
