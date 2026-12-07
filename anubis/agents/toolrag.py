"""Tool-RAG: projecao lexical da lista de tools de um agente.

Dado o conjunto de tools ja resolvido para o papel, mantem as tools de controle
(``_CORE``) e, entre as demais, so as ``topk`` mais relevantes a uma query (goal +
tarefa atual) por sobreposicao de tokens com nome + descricao. Apenas REMOVE tools:
nunca adiciona, nunca reescreve schema/descricao. Desligado por padrao (``Settings
.tool_rag``); util quando o catalogo cresce (muitas tools de MCP).
"""

from __future__ import annotations

import re

#: Tools de controle sempre mantidas (fluxo do loop/master), fora do top-k.
_CORE: frozenset[str] = frozenset(
    {
        "thinking", "notes", "load_skill", "shell", "finish", "agent_finish",
        "graph_tools", "agents_graph", "ask_operator",
    }
)

_TOKEN = re.compile(r"[a-z0-9]+")


def _tokens(text: str) -> set[str]:
    return set(_TOKEN.findall(text.lower()))


def project_tools(
    names: tuple[str, ...],
    descriptions: dict[str, str],
    query: str,
    *,
    topk: int = 12,
) -> tuple[str, ...]:
    """Devolve ``names`` podado: core + as ``topk`` nao-core mais relevantes a ``query``.

    Preserva a ordem original. Catalogo pequeno (<= core + topk) passa inteiro.
    """
    non_core = [n for n in names if n not in _CORE]
    if topk <= 0 or len(non_core) <= topk:
        return names
    q = _tokens(query)
    if not q:
        return names
    scored: list[tuple[int, str]] = []
    for name in non_core:
        toks = _tokens(name) | _tokens(descriptions.get(name, ""))
        scored.append((len(q & toks), name))
    # mais relevantes primeiro; empate mantem a ordem de chegada (estavel).
    keep = {n for _, n in sorted(scored, key=lambda s: s[0], reverse=True)[:topk]}
    return tuple(n for n in names if n in _CORE or n in keep)
