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


#: Tools liberadas por papel (nomes conforme anubis.tools). Ajustar na fase 2.
ROLE_TOOLS: dict[Role, tuple[str, ...]] = {
    Role.ORCHESTRATOR: ("agents_graph", "graph_tools", "todo", "thinking", "finish"),
    Role.RECON: ("shell", "agent_browser", "web_search", "graph_tools", "notes"),
    Role.EXPLOIT: ("shell", "proxy", "python_runtime", "agent_browser", "finding_recorder"),
    Role.POST_EXPLOIT: ("shell", "python_runtime", "finding_recorder"),
    Role.REPORTER: ("reporting", "graph_tools"),
    Role.RETESTER: ("shell", "proxy", "finding_recorder"),
}
