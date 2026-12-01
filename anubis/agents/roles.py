"""Papéis de agente do ANUBIS (camada ②)."""

from __future__ import annotations

from enum import StrEnum


class Role(StrEnum):
    ORCHESTRATOR = "orchestrator"  # master: autoridade, decide e despacha
    PLANNER = "planner"            # gerente: estrategia, monta o plano de tarefas
    RESEARCHER = "researcher"      # gerente: OSINT, pesquisa o que nao esta mapeado
    RECON = "recon"                # enumeração de superfície
    EXPLOIT = "exploit"            # valida e explora com PoC
    POST_EXPLOIT = "post_exploit"  # pós-exploração dentro do escopo
    REPORTER = "reporter"          # consolida findings (integra SysReptor)
    RETESTER = "retester"          # revalida: reproducible / fixed / cannot-confirm


#: Gerentes de coordenacao (abaixo do master): aconselham, nao tocam o alvo e nao
#: executam a kill chain. O master (ORCHESTRATOR) mantem a autoridade: o Planejador
#: propoe o plano e o Pesquisador traz inteligencia; quem despacha e sempre o master.
COORDINATION_ROLES: frozenset[Role] = frozenset({Role.PLANNER, Role.RESEARCHER})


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
    Role.PLANNER: 0,
    Role.RESEARCHER: 0,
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
        "thinking", "notes", "load_skill", "recall", "agents_graph", "graph_tools",
        "ask_operator", "finish",
    ),
    # Planejador: so raciocina e planeja (nao toca o alvo). Le o grafo (graph_tools
    # view), consulta o checkpoint com `recall` e entrega o plano ao master.
    Role.PLANNER: ("thinking", "notes", "load_skill", "recall", "graph_tools", "agent_finish"),
    # Pesquisador: OSINT/levantamento. Usa o shell pra pesquisa passiva, registra a
    # inteligencia no grafo, consulta o checkpoint com `recall` e entrega o brief.
    Role.RESEARCHER: (
        "thinking", "notes", "load_skill", "recall", "shell", "read_output", "graph_tools",
        "agent_finish",
    ),
    Role.RECON: _WORKER_TOOLS,
    Role.EXPLOIT: _WORKER_TOOLS,
    Role.POST_EXPLOIT: _WORKER_TOOLS,
    # Reporter: consolida o relatorio. `recall` da acesso a TODO o historico do
    # engajamento (findings/assets/notas do run + checkpoint anterior) para o report
    # sair completo, sem perder contexto do que o time fez.
    Role.REPORTER: ("thinking", "recall", "proxy_flows", "screenshot", "graph_tools", "finish"),
    Role.RETESTER: (
        "thinking", "notes", "shell", "read_output", "proxy_flows", "screenshot",
        "graph_tools", "agent_finish",
    ),
}
