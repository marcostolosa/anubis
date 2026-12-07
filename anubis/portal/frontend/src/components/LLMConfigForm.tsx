import { type FormEvent, type ReactNode, useState } from "react";

import { api, ApiError } from "../api";
import type { LLMConfigInput, LLMConfigView, LLMProvider } from "../types";

interface ProviderMeta {
  label: string;
  hint: string;
  modelPlaceholder: string;
  needsKey: boolean;
  needsBase: boolean;
}

const PROVIDERS: Record<LLMProvider, ProviderMeta> = {
  openrouter: {
    label: "OpenRouter",
    hint: "Um gateway, centenas de modelos. Precisa de uma API key (sk-or-...).",
    modelPlaceholder: "deepseek/deepseek-chat",
    needsKey: true,
    needsBase: false,
  },
  anthropic: {
    label: "Anthropic",
    hint: "Claude direto da Anthropic. Precisa de ANTHROPIC_API_KEY.",
    modelPlaceholder: "claude-3-5-sonnet-20241022",
    needsKey: true,
    needsBase: false,
  },
  openai: {
    label: "OpenAI",
    hint: "GPT direto da OpenAI. Precisa de OPENAI_API_KEY.",
    modelPlaceholder: "gpt-4o",
    needsKey: true,
    needsBase: false,
  },
  google: {
    label: "Google Gemini",
    hint: "Gemini via API do Google. Precisa de GEMINI_API_KEY.",
    modelPlaceholder: "gemini-1.5-pro",
    needsKey: true,
    needsBase: false,
  },
  local: {
    label: "Local (Ollama / LM Studio)",
    hint: "Endpoint OpenAI-compativel na sua maquina. Sem key, mas precisa do api_base.",
    modelPlaceholder: "ollama/llama3",
    needsKey: false,
    needsBase: true,
  },
  codex: {
    label: "Assinatura Codex",
    hint: "Usa o login local do Codex CLI. Sem API key.",
    modelPlaceholder: "(opcional) deixe vazio p/ o padrao da conta",
    needsKey: false,
    needsBase: false,
  },
  claude: {
    label: "Assinatura Claude",
    hint: "Usa o login local do Claude Code CLI. Sem API key. Padrao: Opus 4.8.",
    modelPlaceholder: "vazio = opus (Opus 4.8, o melhor p/ cyber)",
    needsKey: false,
    needsBase: false,
  },
};

const ORDER: LLMProvider[] = [
  "openrouter",
  "anthropic",
  "openai",
  "google",
  "local",
  "codex",
  "claude",
];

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

export function LLMConfigForm({
  initial,
  onSaved,
}: {
  initial: LLMConfigView;
  onSaved?: (cfg: LLMConfigView) => void;
}) {
  const [provider, setProvider] = useState<LLMProvider>(initial.provider);
  const [model, setModel] = useState(initial.model);
  const [apiBase, setApiBase] = useState(initial.api_base ?? "");
  const [apiKey, setApiKey] = useState("");
  const [language, setLanguage] = useState(initial.language || "pt-BR");
  const [fallback, setFallback] = useState(initial.fallback_models.join("\n"));
  const [keySet, setKeySet] = useState(initial.api_key_set);
  const [token, setToken] = useState("");
  const [tokenSet, setTokenSet] = useState(initial.token_set);
  const [busy, setBusy] = useState<"save" | "test" | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [ok, setOk] = useState<string | null>(null);

  const meta = PROVIDERS[provider];

  function body(): LLMConfigInput {
    return {
      provider,
      model: model.trim(),
      fallback_models: fallback
        .split("\n")
        .map((v) => v.trim())
        .filter(Boolean),
      api_base: apiBase.trim() || null,
      api_key: apiKey.trim() || null,
      subscription_token: token.trim() || null,
      language,
    };
  }

  async function test() {
    setBusy("test");
    setError(null);
    setOk(null);
    try {
      const result = await api.testLLMSettings(body());
      if (result.ok) setOk(result.message);
      else setError(result.message);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "falha ao testar");
    } finally {
      setBusy(null);
    }
  }

  async function save(event: FormEvent) {
    event.preventDefault();
    setBusy("save");
    setError(null);
    setOk(null);
    try {
      const saved = await api.putLLMSettings(body());
      setKeySet(saved.api_key_set);
      setTokenSet(saved.token_set);
      setApiKey("");
      setToken("");
      setOk("Configuracao salva.");
      onSaved?.(saved);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "falha ao salvar");
    } finally {
      setBusy(null);
    }
  }

  return (
    <form onSubmit={save} className="space-y-4">
      <Field label="Provedor">
        <div className="grid grid-cols-2 gap-2 sm:grid-cols-3">
          {ORDER.map((p) => (
            <button
              key={p}
              type="button"
              onClick={() => {
                setProvider(p);
                setError(null);
                setOk(null);
              }}
              className={`rounded border px-3 py-2 text-left text-sm transition ${
                provider === p
                  ? "border-gold/50 bg-gold/10 text-ink"
                  : "border-line bg-surface-raised text-ink-muted hover:border-line-strong hover:text-ink"
              }`}
            >
              {PROVIDERS[p].label}
            </button>
          ))}
        </div>
        <p className="mt-2 text-xs text-ink-faint">{meta.hint}</p>
      </Field>

      <Field label="Modelo" hint="sintaxe provider/model">
        <input
          className="field font-mono text-xs"
          value={model}
          onChange={(e) => setModel(e.target.value)}
          placeholder={meta.modelPlaceholder}
        />
      </Field>

      {meta.needsBase && (
        <Field label="API base" hint="endpoint local">
          <input
            className="field font-mono text-xs"
            value={apiBase}
            onChange={(e) => setApiBase(e.target.value)}
            placeholder="http://localhost:11434"
          />
        </Field>
      )}

      {meta.needsKey && (
        <Field label="API key" hint={keySet ? "ja configurada - deixe vazio p/ manter" : "obrigatoria"}>
          <input
            className="field font-mono text-xs"
            type="password"
            value={apiKey}
            autoComplete="off"
            onChange={(e) => setApiKey(e.target.value)}
            placeholder={keySet ? "••••••••••••  (guardada)" : "sk-..."}
          />
        </Field>
      )}

      {provider === "claude" && (
        <div className="rounded-lg border border-gold/30 bg-gold/5 p-3">
          <p className="text-sm font-medium text-gold">Login da assinatura Claude</p>
          <ol className="mt-1.5 list-decimal space-y-1 pl-4 text-xs text-ink-muted">
            <li>
              Na sua maquina (logada no Claude Code), rode:{" "}
              <code className="rounded bg-base/60 px-1 py-0.5 font-mono text-cyan">
                claude setup-token
              </code>
            </li>
            <li>Aprove no navegador que abrir.</li>
            <li>Copie o token que ele imprime e cole abaixo. Salvo, os agentes ja usam.</li>
          </ol>
          <input
            className="field mt-2.5 font-mono text-xs"
            type="password"
            autoComplete="off"
            value={token}
            onChange={(e) => setToken(e.target.value)}
            placeholder={tokenSet ? "••••••••••••  (token guardado)" : "cole o token aqui..."}
          />
          <p className="mt-1 text-[11px] text-ink-faint">
            {tokenSet
              ? "Token guardado - deixe vazio para manter. Use 'Testar' para validar."
              : "O token fica so no servidor, nunca volta pela API. Exige plano Pro/Max/Team."}
          </p>
        </div>
      )}

      <Field label="Modelos de fallback" hint="opcional, um por linha">
        <textarea
          className="field min-h-16 font-mono text-xs"
          value={fallback}
          onChange={(e) => setFallback(e.target.value)}
          placeholder={"openrouter/anthropic/claude-3.5-sonnet"}
        />
      </Field>

      <Field label="Idioma dos agentes" hint="como o agente raciocina e conversa">
        <select
          className="field"
          value={language}
          onChange={(e) => setLanguage(e.target.value)}
        >
          <option value="pt-BR">Português (Brasil)</option>
          <option value="en">English</option>
          <option value="es">Español</option>
        </select>
      </Field>

      {error && (
        <p className="rounded border border-sev-critical/40 bg-sev-critical/10 px-3 py-2 text-sm text-sev-critical">
          {error}
        </p>
      )}
      {ok && (
        <p className="rounded border border-ok/40 bg-ok/10 px-3 py-2 text-sm text-ok">{ok}</p>
      )}

      <div className="flex gap-2 pt-1">
        <button type="submit" className="btn-primary" disabled={busy !== null}>
          {busy === "save" ? "Salvando..." : "Salvar"}
        </button>
        <button type="button" className="btn-ghost" onClick={test} disabled={busy !== null}>
          {busy === "test" ? "Testando..." : "Testar conexao"}
        </button>
      </div>
    </form>
  );
}
