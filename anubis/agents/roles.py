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
ROLE_TOOLS: dict[Role, tuple[str, ...]] = {
    Role.ORCHESTRATOR: (
        "thinking", "notes", "load_skill", "agents_graph", "graph_tools", "finish",
    ),
    Role.RECON: ("thinking", "notes", "load_skill", "shell", "graph_tools", "agent_finish"),
    Role.EXPLOIT: ("thinking", "notes", "load_skill", "shell", "graph_tools", "agent_finish"),
    Role.POST_EXPLOIT: (
        "thinking", "notes", "load_skill", "shell", "graph_tools", "agent_finish",
    ),
    Role.REPORTER: ("thinking", "graph_tools", "finish"),
    Role.RETESTER: ("thinking", "notes", "shell", "graph_tools", "agent_finish"),
}
