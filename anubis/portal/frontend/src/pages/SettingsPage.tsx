import { useEffect, useState } from "react";

import { api, ApiError } from "../api";
import { useAuth } from "../auth";
import { LLMConfigForm } from "../components/LLMConfigForm";
import { CaidoForm } from "../components/CaidoForm";
import { SysReptorForm } from "../components/SysReptorForm";
import { formatDate, Spinner } from "../components/ui";
import type { LLMConfigView } from "../types";

export function SettingsPage() {
  const { user } = useAuth();
  const [cfg, setCfg] = useState<LLMConfigView | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api
      .getLLMSettings()
      .then(setCfg)
      .catch((err) => setError(err instanceof ApiError ? err.message : "falha ao carregar"));
  }, []);

  const isAdmin = user?.role === "admin";

  return (
    <div className="mx-auto max-w-3xl px-8 py-8">
      <header className="border-b border-line pb-5">
        <p className="label">Configuracoes</p>
        <h1 className="mt-1 text-2xl font-semibold">Modelo de linguagem (LLM)</h1>
        <p className="mt-1 text-sm text-ink-muted">
          O cerebro dos agentes. Toda inferencia passa pelo gateway LiteLLM; a API key fica
          apenas no servidor do portal e nunca volta pela API.
        </p>
      </header>

      {error && <p className="mt-6 text-sm text-sev-critical">{error}</p>}

      <div className="mt-6">
        {cfg === null ? (
          <Spinner label="Carregando configuracao..." />
        ) : (
          <div className="panel p-6">
            <div className="mb-5 flex items-center justify-between">
              <div>
                <p className="text-sm font-medium text-ink">
                  {cfg.configured ? "LLM configurado" : "LLM nao configurado"}
                </p>
                <p className="mt-0.5 text-xs text-ink-faint">
                  {cfg.configured
                    ? `${cfg.provider} · ${cfg.model || "(padrao da conta)"} · atualizado ${formatDate(cfg.updated_at)}`
                    : "Sem um LLM, os agentes sobem o sandbox mas nao raciocinam."}
                </p>
              </div>
              <span
                className={`chip ${cfg.configured ? "border-ok/40 text-ok" : "border-sev-high/40 text-sev-high"}`}
              >
                <span className={`h-1.5 w-1.5 rounded-full ${cfg.configured ? "bg-ok" : "bg-sev-high"}`} />
                {cfg.configured ? "pronto" : "pendente"}
              </span>
            </div>

            {isAdmin ? (
              <LLMConfigForm initial={cfg} onSaved={setCfg} />
            ) : (
              <p className="rounded border border-line bg-surface-raised px-3 py-2 text-sm text-ink-muted">
                Somente um admin pode alterar a configuracao de LLM. Peca ao admin da organizacao.
              </p>
            )}
          </div>
        )}
      </div>

      <div className="mt-8">
        <p className="label mb-2">Relatórios · SysReptor</p>
        {isAdmin ? (
          <SysReptorForm />
        ) : (
          <p className="rounded border border-line bg-surface-raised px-3 py-2 text-sm text-ink-muted">
            Somente um admin pode configurar o SysReptor.
          </p>
        )}
      </div>

      <div className="mt-8">
        <p className="label mb-2">Evidência · Caido (proxy HTTP)</p>
        {isAdmin ? (
          <CaidoForm />
        ) : (
          <p className="rounded border border-line bg-surface-raised px-3 py-2 text-sm text-ink-muted">
            Somente um admin pode configurar o Caido.
          </p>
        )}
      </div>
    </div>
  );
}
