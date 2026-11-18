"""Tool `finish` — encerra o trabalho do agente."""

from __future__ import annotations

from anubis.tools.base import tool


@tool("finish", "Encerra a execução do agente com um resumo do resultado.")
def finish(summary: str) -> str:
    return summary
