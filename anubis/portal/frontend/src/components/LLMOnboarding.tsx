import { useEffect, useState } from "react";
import { Link } from "react-router-dom";

import { api } from "../api";
import { useAuth } from "../auth";
import type { LLMConfigView } from "../types";
import { LLMConfigForm } from "./LLMConfigForm";

const DISMISS_KEY = "anubis.portal.llm_onboarding_dismissed";

/** Overlay de boas-vindas que pede a config de LLM enquanto ela nao existir. */
export function LLMOnboarding() {
  const { user } = useAuth();
  const [cfg, setCfg] = useState<LLMConfigView | null>(null);
  const [dismissed, setDismissed] = useState(
    () => sessionStorage.getItem(DISMISS_KEY) === "1",
  );

  useEffect(() => {
    api
      .getLLMSettings()
      .then(setCfg)
      .catch(() => setCfg(null));
  }, []);

  if (cfg === null || cfg.configured || dismissed) return null;

  const isAdmin = user?.role === "admin";

  function dismiss() {
    sessionStorage.setItem(DISMISS_KEY, "1");
    setDismissed(true);
  }

  return (
    <div className="fixed inset-0 z-30 flex items-center justify-center bg-black/60 p-4 backdrop-blur-sm">
      <div className="w-full max-w-lg animate-fade-up overflow-y-auto rounded-lg border border-line bg-surface p-7 shadow-panel">
        <div className="flex items-start justify-between">
          <div>
            <p className="label text-gold/80">Bem-vindo ao 4NUB15</p>
            <h2 className="mt-1 text-lg font-semibold">Configure o LLM dos agentes</h2>
            <p className="mt-1 text-sm text-ink-muted">
              Os agentes precisam de um modelo de linguagem para raciocinar. Escolha um provedor
              para comecar. A API key fica so no servidor.
            </p>
          </div>
          <button type="button" onClick={dismiss} className="btn-quiet px-2 py-1 text-sm">
            Depois
          </button>
        </div>

        <div className="mt-6">
          {isAdmin ? (
            <LLMConfigForm
              initial={cfg}
              onSaved={(saved) => {
                setCfg(saved);
                if (saved.configured) {
                  sessionStorage.removeItem(DISMISS_KEY);
                }
              }}
            />
          ) : (
            <div className="space-y-4">
              <p className="rounded border border-line bg-surface-raised px-3 py-2 text-sm text-ink-muted">
                Somente um admin pode configurar o LLM. Peca ao admin da organizacao para abrir
                Configuracoes e escolher um provedor.
              </p>
              <Link to="/settings" className="btn-ghost inline-block" onClick={dismiss}>
                Ver Configuracoes
              </Link>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
