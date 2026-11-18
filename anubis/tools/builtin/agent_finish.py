"""Tool `agent_finish` - encerra o trabalho de um sub-agente (worker) da fase 2.

Contraparte de ``finish`` para os agentes especializados do Graph of Agents: grava
o resultado (summary/outcome) como um :class:`~anubis.graph.models.Attempt` no
exploration graph e materializa os findings provados no dual-graph, via o
:class:`~anubis.core.orchestration.AgentRuntime`. Fora de um runtime (ex.: uso
isolado) cai no comportamento de ``finish``, registrando findings no contexto.
"""

from __future__ import annotations

from typing import Any

from anubis.graph.models import build_finding
from anubis.tools.base import tool
from anubis.tools.context import current_context


@tool(
    "agent_finish",
    "Encerra este sub-agente: registra resultado (summary/outcome) e findings no grafo.",
)
def agent_finish(
    summary: str,
    outcome: str = "success",
    findings: list[dict[str, Any]] | None = None,
) -> str:
    ctx = current_context()
    runtime = ctx.runtime
    if runtime is not None:
        n = runtime.finish_agent(
            ctx.agent_name, summary=summary, outcome=outcome, findings=findings
        )
        if n < 0:
            return (
                f"[agent_finish] {ctx.agent_name} nao e um sub-agente despachado; "
                "nada registrado."
            )
        return f"[agent_finish] {summary.strip()} (outcome={outcome}, findings={n})"

    # Fallback single-agent: sem runtime, registra findings direto no contexto.
    recorded = 0
    for i, raw in enumerate(findings or [], start=1):
        if not isinstance(raw, dict):
            continue
        ctx.add_finding(build_finding(raw, i))
        recorded += 1
    return f"[agent_finish] {summary.strip()} (outcome={outcome}, findings={recorded})"
