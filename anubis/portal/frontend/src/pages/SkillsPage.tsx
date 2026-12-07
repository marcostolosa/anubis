import { useEffect, useMemo, useState } from "react";

import { api, ApiError } from "../api";
import { useAuth } from "../auth";
import { Spinner } from "../components/ui";
import type { SkillSummary } from "../types";

export function SkillsPage() {
  const { user } = useAuth();
  const isAdmin = user?.role === "admin";
  const [skills, setSkills] = useState<SkillSummary[] | null>(null);
  const [query, setQuery] = useState("");
  const [selected, setSelected] = useState<string | null>(null);
  const [content, setContent] = useState("");
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api
      .listSkills()
      .then(setSkills)
      .catch((err) => setError(err instanceof ApiError ? err.message : "falha ao carregar skills"));
  }, []);

  async function open(name: string) {
    setMsg(null);
    try {
      const s = await api.getSkillSource(name);
      setSelected(name);
      setContent(s.content);
    } catch (err) {
      setMsg({ ok: false, text: err instanceof ApiError ? err.message : "falha ao abrir" });
    }
  }

  async function validate() {
    setBusy(true);
    setMsg(null);
    try {
      const r = await api.validateSkill(content);
      setMsg({ ok: r.ok, text: r.ok ? "Sintaxe válida." : (r.error ?? "inválido") });
    } catch (err) {
      setMsg({ ok: false, text: err instanceof ApiError ? err.message : "falha ao validar" });
    } finally {
      setBusy(false);
    }
  }

  async function save() {
    if (!selected) return;
    setBusy(true);
    setMsg(null);
    try {
      await api.saveSkill(selected, content);
      setMsg({ ok: true, text: "Salvo." });
    } catch (err) {
      setMsg({ ok: false, text: err instanceof ApiError ? err.message : "falha ao salvar" });
    } finally {
      setBusy(false);
    }
  }

  const groups = useMemo(() => {
    const q = query.trim().toLowerCase();
    const filtered = (skills ?? []).filter(
      (s) => !q || `${s.name} ${s.family} ${s.description}`.toLowerCase().includes(q),
    );
    const map = new Map<string, SkillSummary[]>();
    for (const s of filtered) {
      const fam = s.family || "geral";
      const list = map.get(fam) ?? [];
      list.push(s);
      map.set(fam, list);
    }
    return [...map.entries()].sort((a, b) => a[0].localeCompare(b[0]));
  }, [skills, query]);

  return (
    <div className="mx-auto w-full max-w-[1760px] px-6 py-7">
      <header className="border-b border-line pb-5">
        <p className="label">Sistema</p>
        <h1 className="mt-1 text-2xl font-semibold">Skills</h1>
        <p className="mt-1 text-sm text-ink-muted">
          Edite os playbooks SKILL.md. O validador impede salvar algo quebrado (frontmatter +
          corpo). {isAdmin ? "" : "Somente leitura — apenas admin edita."}
        </p>
      </header>

      {error && <p className="mt-6 text-sm text-sev-critical">{error}</p>}

      {skills === null ? (
        <div className="mt-6">
          <Spinner label="Carregando skills..." />
        </div>
      ) : (
        <div className="mt-6 grid gap-5 lg:grid-cols-[320px_1fr]">
          <aside className="panel flex max-h-[72vh] flex-col overflow-hidden p-0">
            <div className="border-b border-line p-3">
              <input
                className="field text-xs"
                placeholder={`Buscar entre ${skills.length} skills...`}
                value={query}
                onChange={(e) => setQuery(e.target.value)}
              />
            </div>
            <div className="min-h-0 flex-1 overflow-y-auto p-2">
              {groups.map(([fam, list]) => (
                <div key={fam} className="mb-2">
                  <p className="label px-2 py-1">{fam}</p>
                  {list.map((s) => (
                    <button
                      key={s.name}
                      onClick={() => open(s.name)}
                      title={s.description}
                      className={`block w-full truncate rounded px-2 py-1.5 text-left text-xs transition ${
                        selected === s.name
                          ? "bg-gold/10 text-ink"
                          : "text-ink-muted hover:bg-surface-raised hover:text-ink"
                      }`}
                    >
                      {s.name}
                    </button>
                  ))}
                </div>
              ))}
            </div>
          </aside>

          <section className="panel flex min-w-0 flex-col p-0">
            {selected === null ? (
              <div className="flex h-[60vh] items-center justify-center text-sm text-ink-faint">
                Selecione uma skill para editar.
              </div>
            ) : (
              <>
                <div className="flex items-center justify-between border-b border-line px-4 py-2.5">
                  <span className="font-mono text-sm text-ink">{selected}</span>
                  <div className="flex items-center gap-2">
                    <button onClick={validate} disabled={busy} className="btn-ghost px-3 py-1 text-xs">
                      Validar
                    </button>
                    {isAdmin && (
                      <button onClick={save} disabled={busy} className="btn-primary px-3 py-1 text-xs">
                        {busy ? "..." : "Salvar"}
                      </button>
                    )}
                  </div>
                </div>
                <textarea
                  value={content}
                  onChange={(e) => setContent(e.target.value)}
                  readOnly={!isAdmin}
                  spellCheck={false}
                  className="field min-h-[60vh] flex-1 resize-none rounded-none border-0 font-mono text-[12.5px] leading-relaxed focus:ring-0"
                />
                {msg && (
                  <p
                    className={`border-t border-line px-4 py-2 text-xs ${
                      msg.ok ? "text-ok" : "text-sev-critical"
                    }`}
                  >
                    {msg.text}
                  </p>
                )}
              </>
            )}
          </section>
        </div>
      )}
    </div>
  );
}
