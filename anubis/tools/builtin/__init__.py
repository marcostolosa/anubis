"""ANUBIS :: tools/builtin

Importar este pacote registra as tools builtin no catálogo global
(``anubis.tools.base.registry``) via o decorator ``@tool``.
"""

from __future__ import annotations

from anubis.tools.builtin import (
    agent_finish,
    agents_graph,
    finish,
    graph_tools,
    load_skill,
    notes,
    shell,
    thinking,
)

__all__ = [
    "agent_finish",
    "agents_graph",
    "finish",
    "graph_tools",
    "load_skill",
    "notes",
    "shell",
    "thinking",
]
