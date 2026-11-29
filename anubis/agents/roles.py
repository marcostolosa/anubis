"""Papéis de agente do ANUBIS (camada ②)."""

from __future__ import annotations

from enum import StrEnum


class Role(StrEnum):
    ORCHESTRATOR = "orchestrator"  # planner: decompõe goal em tarefas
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
    "thinking", "notes", "load_skill", "shell", "read_output", "proxy_flows", "screenshot",
    "graph_tools", "agent_finish",
)

#: Fases da kill chain (O-006): stepper do cockpit + evento ``phase_changed``.
PHASES: tuple[str, ...] = ("recon", "exploit", "post-exploit", "triagem")
#: Indice da fase de cada papel em ``PHASES`` (o run avanca ate a fase mais alta ativa).
ROLE_PHASE: dict[Role, int] = {
    Role.ORCHESTRATOR: 0,
    Role.RECON: 0,
    Role.EXPLOIT: 1,
    Role.POST_EXPLOIT: 2,
    Role.RETESTER: 3,
    Role.REPORTER: 3,
}


#: Papeis de baixo valor cognitivo roteados para o modelo barato (model tiering,
#: P-004) quando ``LLMSettings.cheap_model`` esta definido. O REPORTER so consolida
#: findings ja provados em texto - nao precisa do modelo frontier.
CHEAP_ROLES: frozenset[Role] = frozenset({Role.REPORTER})

ROLE_TOOLS: dict[Role, tuple[str, ...]] = {
    Role.ORCHESTRATOR: (
        "thinking", "notes", "load_skill", "agents_graph", "graph_tools",
        "ask_operator", "finish",
    ),
    Role.RECON: _WORKER_TOOLS,
    Role.EXPLOIT: _WORKER_TOOLS,
    Role.POST_EXPLOIT: _WORKER_TOOLS,
    Role.REPORTER: ("thinking", "proxy_flows", "screenshot", "graph_tools", "finish"),
    Role.RETESTER: (
        "thinking", "notes", "shell", "read_output", "proxy_flows", "screenshot",
        "graph_tools", "agent_finish",
    ),
}
