"""Tool `finish` - encerra o trabalho do agente.

Além do resumo, o agente pode anexar os findings que conseguiu *provar* durante a
tarefa. Cada finding é materializado como :class:`~anubis.graph.models.Finding` no
contexto do scan (o recorder dedicado/`finding_recorder` entra em fases futuras).
"""

from __future__ import annotations

from typing import Any

from anubis.graph.models import build_finding
from anubis.tools.base import tool
from anubis.tools.context import current_context


@tool("finish", "Encerra a execução do agente com um resumo e os findings provados.")
def finish(summary: str, findings: list[dict[str, Any]] | None = None) -> str:
    ctx = current_context()
    recorded = 0
    for i, raw in enumerate(findings or [], start=1):
        if not isinstance(raw, dict):
            continue
        finding = build_finding(raw, i)
        ctx.add_finding(finding)
        if ctx.store is not None:
            ctx.store.add_finding(finding)
        recorded += 1
    return f"[finish] {summary.strip()} (findings registrados: {recorded})"
