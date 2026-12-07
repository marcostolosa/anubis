"""Tool `load_skill` - carrega um pacote SKILL.md no contexto do agente.

As skills do ANUBIS sao playbooks em ``anubis/skills/<nome>/SKILL.md`` (ver
``anubis.skills.loader``). Esta tool resolve uma skill pelo ``name`` e devolve o
corpo Markdown para o LLM seguir como procedimento. Em caso de nome invalido,
devolve uma mensagem com as skills disponiveis em vez de levantar excecao, para
o agente poder se corrigir no proprio loop.
"""

from __future__ import annotations

from anubis.skills.loader import list_skills
from anubis.tools.base import tool
from anubis.tools.context import current_context


@tool(
    "load_skill",
    "Carrega um playbook SKILL.md pelo nome e devolve o procedimento para seguir.",
)
def load_skill(name: str) -> str:
    key = name.strip()
    skills = list_skills()  # varredura unica: serve tanto a busca quanto o fallback
    # O catalogo usa nomes SEM namespace (``httpx``, ``nmap``); o modelo as vezes
    # inventa um prefixo (``tooling/httpx``, ``skills/nmap``) ou muda a caixa. Toleramos
    # ambos: casa exato, depois pelo ultimo segmento do caminho, depois ignorando caixa.
    base = key.rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
    wanted = {key.lower(), base.lower()}
    for skill in skills:
        if skill.name == key or skill.name == base or skill.name.lower() in wanted:
            try:  # contabilidade de cobertura de skills (best-effort)
                current_context().skills_used.add(skill.name)
            except RuntimeError:
                pass
            return f"[load_skill] {skill.name} - {skill.description}\n\n{skill.body}"
    available = ", ".join(s.name for s in skills) or "(nenhuma)"
    return f"[load_skill] skill {key!r} nao encontrada. Disponiveis: {available}."
