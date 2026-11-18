"""Tool `thinking` — espaço de raciocínio do agente (não executa nada).

Permite ao agente registrar um passo de raciocínio/planejamento explícito. O
conteúdo é ecoado de volta (vira parte da trilha), mas não toca o alvo.
"""

from __future__ import annotations

from anubis.tools.base import tool


@tool("thinking", "Registra um passo de raciocínio/planejamento (não executa ações).")
def thinking(thought: str) -> str:
    return f"[thinking] {thought.strip()}"
