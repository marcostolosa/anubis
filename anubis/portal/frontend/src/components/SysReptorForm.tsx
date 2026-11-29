import { type FormEvent, type ReactNode, useEffect, useState } from "react";

import { api, ApiError } from "../api";
import type { SysReptorConfigView, SysReptorDesign, SysReptorTemplate } from "../types";

function Field({ label, hint, children }: { label: string; hint?: string; children: ReactNode }) {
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

export function SysReptorForm() {
  const [cfg, setCfg] = useState<SysReptorConfigView | null>(null);
  const [baseUrl, setBaseUrl] = useState("");
  const [designId, setDesignId] = useState("");
  const [templateId, setTemplateId] = useState("");
  const [token, setToken] = useState("");
  const [designs, setDesigns] = useState<SysReptorDesign[]>([]);
  const [templates, setTemplates] = useState<SysReptorTemplate[]>([]);
  const [busy, setBusy] = useState(false);
  const [fetching, setFetching] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [ok, setOk] = useState<string | null>(null);

  async function fetchOptions() {
    setFetching(true);
    setError(null);
    try {
      const r = await api.listSysreptorOptions({
        base_url: baseUrl.trim(),
        token: token.trim() || null,
        design_id: "",
      });
      setDesigns(r.designs);
      setTemplates(r.templates);
      if (r.designs.length && !designId) setDesignId(r.designs[0].id);
      if (!r.designs.length) setError("nenhum design encontrado nesse SysReptor");
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "falha ao buscar designs e templates");
    } finally {
      setFetching(false);
    }
  }

  useEffect(() => {
    api
      .getSysreptorSettings()
      .then((c) => {
        setCfg(c);
        setBaseUrl(c.base_url || "http://localhost:8070");
        setDesignId(c.design_id);
        setTemplateId(c.finding_template_id);
      })
      .catch(() =>
        setCfg({
          base_url: "",
          design_id: "",
          finding_template_id: "",
          configured: false,
          token_set: false,
          updated_at: null,
        }),
      );
  }, []);

  async function save(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError(null);
    setOk(null);
    try {
      const saved = await api.putSysreptorSettings({
        base_url: baseUrl.trim(),
        design_id: designId.trim(),
        finding_template_id: templateId.trim(),
        token: token.trim() || null,
      });
      setCfg(saved);
      setToken("");
      setOk("Conectado ao SysReptor e salvo.");
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "falha ao conectar");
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
            {cfg.configured ? "SysReptor conectado" : "SysReptor não configurado"}
          </p>
          <p className="mt-0.5 text-xs text-ink-faint">
            {cfg.configured
              ? `${cfg.base_url} · design ${cfg.design_id.slice(0, 8)}…`
              : "Envie os findings direto pro seu SysReptor, criando um relatório a partir do seu design."}
          </p>
        </div>
        <span
          className={`chip ${cfg.configured ? "border-ok/40 text-ok" : "border-sev-high/40 text-sev-high"}`}
        >
          <span className={`h-1.5 w-1.5 rounded-full ${cfg.configured ? "bg-ok" : "bg-sev-high"}`} />
          {cfg.configured ? "pronto" : "pendente"}
        </span>
      </div>

      <form onSubmit={save} className="space-y-4">
        <Field label="URL do SysReptor">
          <input
            className="field font-mono text-xs"
            value={baseUrl}
            onChange={(e) => setBaseUrl(e.target.value)}
            placeholder="http://localhost:8070"
          />
        </Field>

        <Field
          label="API token"
          hint={cfg.token_set ? "já configurado - deixe vazio p/ manter" : "Settings → API tokens"}
        >
          <input
            className="field font-mono text-xs"
            type="password"
            value={token}
            autoComplete="off"
            onChange={(e) => setToken(e.target.value)}
            placeholder={cfg.token_set ? "••••••••••••" : "sysreptor_..."}
          />
        </Field>

        <div className="flex items-center justify-between">
          <span className="label">Designs e templates</span>
          <button
            type="button"
            onClick={fetchOptions}
            disabled={fetching}
            className="btn-ghost text-xs"
          >
            {fetching ? "Buscando..." : "Buscar no SysReptor"}
          </button>
        </div>

        <Field label="Design do relatório" hint="project type (ex.: Pentest Externo)">
          {designs.length > 0 ? (
            <select className="field" value={designId} onChange={(e) => setDesignId(e.target.value)}>
              {designs.map((d) => (
                <option key={d.id} value={d.id}>
                  {d.name}
                  {d.scope ? ` (${d.scope})` : ""}
                </option>
              ))}
            </select>
          ) : (
            <input
              className="field font-mono text-xs"
              value={designId}
              onChange={(e) => setDesignId(e.target.value)}
              placeholder="informe a URL + token e clique em Buscar no SysReptor"
            />
          )}
        </Field>

        <Field
          label="Template de finding"
          hint="opcional · pré-preenche os findings a partir do template"
        >
          {templates.length > 0 ? (
            <select
              className="field"
              value={templateId}
              onChange={(e) => setTemplateId(e.target.value)}
            >
              <option value="">— nenhum (cria do zero) —</option>
              {templates.map((t) => (
                <option key={t.id} value={t.id}>
                  {t.name}
                  {t.tags ? ` [${t.tags}]` : ""}
                </option>
              ))}
            </select>
          ) : (
            <input
              className="field font-mono text-xs"
              value={templateId}
              onChange={(e) => setTemplateId(e.target.value)}
              placeholder="opcional · aparece após Buscar no SysReptor"
            />
          )}
        </Field>

        {error && (
          <p className="rounded border border-sev-critical/40 bg-sev-critical/10 px-3 py-2 text-sm text-sev-critical">
            {error}
          </p>
        )}
        {ok && <p className="rounded border border-ok/40 bg-ok/10 px-3 py-2 text-sm text-ok">{ok}</p>}

        <button type="submit" className="btn-primary" disabled={busy}>
          {busy ? "Conectando..." : "Salvar e conectar"}
        </button>
      </form>
    </div>
  );
}
