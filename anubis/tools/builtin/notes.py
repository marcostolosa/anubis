"""Tool `notes` - anota fatos/observações da tarefa no contexto do scan.

As notas ficam no :class:`~anubis.tools.context.ToolContext` e serão promovidas a
nós do grafo nas fases seguintes. Por ora servem de memória leve do agente.
"""

from __future__ import annotations

from anubis.tools.base import tool
from anubis.tools.context import current_context


@tool("notes", "Anota uma observação/fato relevante da tarefa (memória do agente).")
def notes(note: str) -> str:
    ctx = current_context()
    text = note.strip()
    ctx.add_note(text)
    return f"[notes] registrada ({len(ctx.notes)} no total): {text}"
