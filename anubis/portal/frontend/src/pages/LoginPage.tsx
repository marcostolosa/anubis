import { type FormEvent, useState } from "react";
import { useNavigate } from "react-router-dom";

import { api, ApiError } from "../api";
import { useAuth } from "../auth";
import { Logo } from "../components/Logo";

export function LoginPage() {
  const { login } = useAuth();
  const navigate = useNavigate();
  const [mode, setMode] = useState<"login" | "bootstrap">("login");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(event: FormEvent) {
    event.preventDefault();
    setError(null);
    setBusy(true);
    try {
      if (mode === "bootstrap") {
        await api.register(username, password, "consultor");
      }
      await login(username, password);
      navigate("/", { replace: true });
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "falha inesperada");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="grid h-full lg:grid-cols-[1.05fr_0.95fr]">
      <section className="relative hidden flex-col justify-between overflow-hidden border-r border-line p-10 lg:flex">
        <div
          className="pointer-events-none absolute inset-0 opacity-70"
          style={{
            background:
              "radial-gradient(640px 420px at 30% 20%, rgba(212,160,23,0.12), transparent 60%), radial-gradient(560px 420px at 80% 90%, rgba(56,189,248,0.12), transparent 60%)",
          }}
        />
        <Logo />
        <div className="relative max-w-md">
          <h1 className="text-[32px] font-semibold leading-tight tracking-tight">
            Orquestrador de <span className="text-gold">offensive security</span> para
            consultores.
          </h1>
          <p className="mt-4 text-[15px] leading-relaxed text-ink-muted">
            Sele engajamentos com regras de engajamento assinadas, dispare scans autorizados e
            acompanhe o Graph of Agents provar vulnerabilidades em tempo real, com evidencia,
            CVSS e OWASP.
          </p>
          <div className="mt-6 flex flex-wrap gap-2">
            <span className="chip">RoE imposta pelo guard</span>
            <span className="chip">Graph of Agents</span>
            <span className="chip">Findings com PoC</span>
          </div>
        </div>
        <p className="relative text-[11px] uppercase tracking-[0.18em] text-ink-faint">
          Uso autorizado apenas · Apache-2.0
        </p>
      </section>

      <section className="flex items-center justify-center p-6">
        <form onSubmit={submit} className="panel w-full max-w-sm animate-fade-up p-7">
          <div className="mb-6 lg:hidden">
            <Logo />
          </div>
          <h2 className="text-xl font-semibold">
            {mode === "login" ? "Entrar no portal" : "Primeiro acesso"}
          </h2>
          <p className="mt-1 text-sm text-ink-muted">
            {mode === "login"
              ? "Acesse com suas credenciais de consultor."
              : "Crie a primeira conta (vira admin da organizacao)."}
          </p>

          <div className="mt-6 space-y-4">
            <div>
              <label className="label mb-1.5 block" htmlFor="username">
                Usuario
              </label>
              <input
                id="username"
                className="field"
                autoComplete="username"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                required
              />
            </div>
            <div>
              <label className="label mb-1.5 block" htmlFor="password">
                Senha
              </label>
              <input
                id="password"
                type="password"
                className="field"
                autoComplete={mode === "login" ? "current-password" : "new-password"}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                required
                minLength={mode === "bootstrap" ? 8 : undefined}
              />
            </div>
          </div>

          {error && (
            <p className="mt-4 rounded border border-sev-critical/40 bg-sev-critical/10 px-3 py-2 text-sm text-sev-critical">
              {error}
            </p>
          )}

          <button type="submit" className="btn-primary mt-6 w-full" disabled={busy}>
            {busy ? "Verificando..." : mode === "login" ? "Entrar" : "Criar admin e entrar"}
          </button>

          <button
            type="button"
            className="btn-quiet mt-2 w-full text-xs"
            onClick={() => {
              setMode(mode === "login" ? "bootstrap" : "login");
              setError(null);
            }}
          >
            {mode === "login" ? "Primeiro acesso? Criar a conta inicial" : "Ja tenho conta — entrar"}
          </button>
        </form>
      </section>
    </div>
  );
}
