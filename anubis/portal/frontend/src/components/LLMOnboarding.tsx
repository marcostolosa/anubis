import { type ReactNode, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { ChevronDown, X } from "lucide-react";

import { api } from "../api";
import { useAuth } from "../auth";
import type { LLMConfigView } from "../types";
import { CaidoForm } from "./CaidoForm";
import { LLMConfigForm } from "./LLMConfigForm";
import { SysReptorForm } from "./SysReptorForm";

const DISMISS_KEY = "anubis.portal.llm_onboarding_dismissed";

/** Secao opcional recolhivel (mantem o onboarding curto). */
function Section({ title, children }: { title: string; children: ReactNode }) {
  const [open, setOpen] = useState(false);
  return (
    <div className="rounded-lg border border-line">
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        className="flex w-full items-center justify-between px-4 py-3 text-left"
      >
        <span className="label">{title}</span>
        <ChevronDown
          className={`h-4 w-4 text-ink-muted transition-transform ${open ? "rotate-180" : ""}`}
        />
      </button>
      {open && <div className="border-t border-line p-4">{children}</div>}
    </div>
  );
}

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

  function dismiss() {
    sessionStorage.setItem(DISMISS_KEY, "1");
    setDismissed(true);
  }

  // Fecha com Esc (sempre da pra sair).
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && dismiss();
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  if (cfg === null || cfg.configured || dismissed) return null;

  const isAdmin = user?.role === "admin";

  return (
    <div
      role="button"
      tabIndex={-1}
      aria-label="Fechar"
      className="fixed inset-0 z-30 flex items-center justify-center bg-black/60 p-4 backdrop-blur-sm"
      onClick={dismiss}
      onKeyDown={(e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          dismiss();
        }
      }}
    >
      <div
        role="presentation"
        className="flex max-h-[88vh] w-full max-w-lg flex-col overflow-hidden rounded-lg border border-line bg-surface shadow-panel"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Header fixo: titulo + sair sempre visiveis */}
        <header className="flex items-start justify-between gap-3 border-b border-line px-6 py-4">
          <div>
            <p className="label text-gold/80">Bem-vindo ao 4NUB15</p>
            <h2 className="mt-1 text-lg font-semibold">Configure o LLM dos agentes</h2>
          </div>
          <button
            type="button"
            onClick={dismiss}
            className="btn-quiet flex shrink-0 items-center gap-1 px-2 py-1 text-sm"
            aria-label="Fechar e configurar depois"
          >
            <X className="h-4 w-4" />
            Depois
          </button>
        </header>

        {/* Corpo rolavel */}
        <div className="flex-1 overflow-y-auto px-6 py-5">
          {isAdmin ? (
            <div className="space-y-4">
              <p className="text-sm text-ink-muted">
                Os agentes precisam de um modelo de linguagem para raciocinar. Escolha um
                provedor. A API key / token fica só no servidor.
              </p>
              <LLMConfigForm
                initial={cfg}
                onSaved={(saved) => {
                  setCfg(saved);
                  if (saved.configured) sessionStorage.removeItem(DISMISS_KEY);
                }}
              />
              <Section title="Opcional · SysReptor (relatórios)">
                <SysReptorForm />
              </Section>
              <Section title="Opcional · Caido (proxy de evidência)">
                <CaidoForm />
              </Section>
            </div>
          ) : (
            <div className="space-y-4">
              <p className="rounded border border-line bg-surface-raised px-3 py-2 text-sm text-ink-muted">
                Somente um admin pode configurar o LLM. Peça ao admin da organização para abrir
                Configurações e escolher um provedor.
              </p>
              <Link to="/settings" className="btn-ghost inline-block" onClick={dismiss}>
                Ver Configurações
              </Link>
            </div>
          )}
        </div>

        {/* Footer fixo: saida garantida */}
        <footer className="flex items-center justify-between border-t border-line px-6 py-3">
          <span className="text-[11px] text-ink-faint">
            Dá para configurar depois em Configurações.
          </span>
          <button type="button" onClick={dismiss} className="btn-ghost px-3 py-1.5 text-sm">
            Fechar
          </button>
        </footer>
      </div>
    </div>
  );
}
