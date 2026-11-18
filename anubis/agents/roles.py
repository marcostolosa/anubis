"""Papéis de agente do ANUBIS (camada ②)."""

from __future__ import annotations

from enum import StrEnum


class Role(StrEnum):
    ORCHESTRATOR = "orchestrator"  # planner: decompõe goal em intents
    RECON = "recon"                # enumeração de superfície
    EXPLOIT = "exploit"            # valida e explora com PoC
    POST_EXPLOIT = "post_exploit"  # pós-exploração dentro do escopo
    REPORTER = "reporter"          # consolida findings (integra SysReptor)
    RETESTER = "retester"          # revalida: reproducible / fixed / cannot-confirm


#: Tools liberadas por papel (nomes conforme anubis.tools.builtin).
#:
#: Fase 2: cada agente recebe so as tools do seu papel + as de grafo. O planner
#: coordena via ``agents_graph``; os workers escrevem no dual-graph via
#: ``graph_tools`` e encerram com ``agent_finish``. Tools de fases futuras
#: (agent_browser, proxy, python_runtime, finding_recorder, reporting, todo) serao
#: adicionadas aqui quando existirem no catalogo.
#: Base comum dos workers especializados (recon/exploit/post_exploit), evitando
#: repetir a mesma tupla em tres lugares.
_WORKER_TOOLS: tuple[str, ...] = (
    "thinking", "notes", "load_skill", "shell", "graph_tools", "agent_finish",
)

ROLE_TOOLS: dict[Role, tuple[str, ...]] = {
    Role.ORCHESTRATOR: (
        "thinking", "notes", "load_skill", "agents_graph", "graph_tools", "finish",
    ),
    Role.RECON: _WORKER_TOOLS,
    Role.EXPLOIT: _WORKER_TOOLS,
    Role.POST_EXPLOIT: _WORKER_TOOLS,
    Role.REPORTER: ("thinking", "graph_tools", "finish"),
    Role.RETESTER: ("thinking", "notes", "shell", "graph_tools", "agent_finish"),
}
