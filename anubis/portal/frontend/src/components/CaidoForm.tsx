import { type FormEvent, useEffect, useState } from "react";

import { api, ApiError } from "../api";
import type { CaidoConfigView } from "../types";

export function CaidoForm() {
  const [cfg, setCfg] = useState<CaidoConfigView | null>(null);
  const [enabled, setEnabled] = useState(false);
  const [key, setKey] = useState("");
  const [pat, setPat] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [ok, setOk] = useState<string | null>(null);

  useEffect(() => {
    api
      .getCaidoSettings()
      .then((c) => {
        setCfg(c);
        setEnabled(c.enabled);
      })
      .catch(() =>
        setCfg({ enabled: false, configured: false, key_set: false, pat_set: false, updated_at: null }),
      );
  }, []);

  async function save(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError(null);
    setOk(null);
    try {
      const saved = await api.putCaidoSettings({
        enabled,
        registration_key: key.trim() || null,
        pat: pat.trim() || null,
      });
      setCfg(saved);
      setKey("");
      setPat("");
      setOk(
        saved.configured
          ? "Caido configurado: proxy de evidência HTTP com projeto por engajamento."
          : "Salvo. Sem chaves/desabilitado, o proxy de evidência é o mitmproxy (padrão).",
      );
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "falha ao salvar");
    } finally {
      setBusy(false);
    }
  }

  if (!cfg) return null;

  return (
    <div className="panel p-6">
      <div className="mb-5 flex items-center justify-between">
        <div>
          <p className="text-sm font-medium text-ink">
            {cfg.configured ? "Caido ativo (proxy de evidência HTTP)" : "Caido (opcional)"}
          </p>
          <p className="mt-0.5 text-xs text-ink-faint">
            Com a chave Teams + PAT, o Caido vira o proxy HTTP/HTTPS com um projeto por
            engajamento (histórico persistente). Sem isso, o padrão é o mitmproxy in-sandbox.
          </p>
        </div>
        <span
          className={`chip ${cfg.configured ? "border-ok/40 text-ok" : "text-ink-muted"}`}
        >
          <span className={`h-1.5 w-1.5 rounded-full ${cfg.configured ? "bg-ok" : "bg-ink-faint"}`} />
          {cfg.configured ? "Caido" : "mitmproxy (padrão)"}
        </span>
      </div>

      <form onSubmit={save} className="space-y-4">
        <label className="flex items-center gap-2 text-sm text-ink">
          <input
            type="checkbox"
            checked={enabled}
            onChange={(e) => setEnabled(e.target.checked)}
            className="h-4 w-4 accent-gold"
          />
          Usar o Caido como proxy de evidência HTTP/HTTPS
        </label>

        <label className="block">
          <span className="label mb-1.5 flex items-center justify-between">
            Registration key (Caido Teams)
            <span className="normal-case tracking-normal text-ink-faint">
              {cfg.key_set ? "já configurada - vazio mantém" : "headless exige plano Teams"}
            </span>
          </span>
          <input
            className="field font-mono text-xs"
            type="password"
            autoComplete="off"
            value={key}
            onChange={(e) => setKey(e.target.value)}
            placeholder={cfg.key_set ? "••••••••••••" : "ckey_..."}
          />
        </label>

        <label className="block">
          <span className="label mb-1.5 flex items-center justify-between">
            Personal Access Token (PAT)
            <span className="normal-case tracking-normal text-ink-faint">
              {cfg.pat_set ? "já configurado - vazio mantém" : "Dashboard → Developer"}
            </span>
          </span>
          <input
            className="field font-mono text-xs"
            type="password"
            autoComplete="off"
            value={pat}
            onChange={(e) => setPat(e.target.value)}
            placeholder={cfg.pat_set ? "••••••••••••" : "caido_..."}
          />
        </label>

        {error && (
          <p className="rounded border border-sev-critical/40 bg-sev-critical/10 px-3 py-2 text-sm text-sev-critical">
            {error}
          </p>
        )}
        {ok && <p className="rounded border border-ok/40 bg-ok/10 px-3 py-2 text-sm text-ok">{ok}</p>}

        <button type="submit" className="btn-primary" disabled={busy}>
          {busy ? "Salvando..." : "Salvar"}
        </button>
      </form>
    </div>
  );
}
