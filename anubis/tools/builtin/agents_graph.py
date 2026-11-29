"""Tool `agents_graph` - Graph of Agents (fase 2).

Usada pelo orchestrator (planner) para despachar e coordenar agentes
especializados em paralelo, sobre o :class:`~anubis.core.orchestration.AgentRuntime`
ativo no :class:`ToolContext`:

- ``create_agent``          - despacha um agente (role recon|exploit|post_exploit) para uma task.
- ``send_message_to_agent`` - envia uma mensagem de coordenacao a um agente.
- ``wait_for_agents``       - aguarda agentes (ou todos) terminarem e devolve seus resumos.
- ``stop_agent``            - solicita a parada de um agente.
- ``view_agent_graph``      - resumo do time de agentes + grafo.
- ``agent_finish``          - encerra o agente corrente (equivalente a tool ``agent_finish``).
"""

from __future__ import annotations

from typing import Any

from anubis.tools.base import tool
from anubis.tools.context import current_context


@tool(
    "agents_graph",
    "Despacha e coordena agentes especializados em paralelo (Graph of Agents).",
)
def agents_graph(
    operation: str,
    *,
    role: str = "recon",
    task: str = "",
    objective: str = "",
    name: str = "",
    message: str = "",
    names: list[str] | None = None,
    summary: str = "",
    outcome: str = "success",
    findings: list[dict[str, Any]] | None = None,
    skills: list[str] | None = None,
) -> str:
    ctx = current_context()
    runtime = ctx.runtime
    if runtime is None:
        return "[agents_graph] runtime indisponivel nesta sessao (modo single-agent)."

    op = operation.strip().lower()
    if op == "create_agent":
        if ctx.agent_name != "orchestrator":
            return "[agents_graph] apenas o orchestrator pode criar agentes."
        # Robusto a confusao de parametro (task/objective/summary): nunca trava o
        # despacho por falta de um campo; se faltar de vez, deriva do papel.
        task = (task or objective or summary).strip() or f"{role}: enumerar e testar o alvo"
        try:
            agent_name = runtime.create_agent(role, task, name or None, skills=skills)
        except ValueError as exc:
            return f"[agents_graph] {exc}"
        extra = f" skills={','.join(skills)}" if skills else ""
        return f"[agents_graph] agente criado: {agent_name} ({role}){extra}"
    if op == "send_message_to_agent":
        if not name or not message:
            return "[agents_graph] send_message_to_agent exige 'name' e 'message'."
        return runtime.send_message(name, message)
    if op == "wait_for_agents":
        done = runtime.wait_for(names)
        if not done:
            return "[agents_graph] nenhum agente para aguardar."
        lines = [f"[agents_graph] {len(done)} agente(s) concluido(s):"]
        for a in done:
            lines.append(f"  {a.name} [{a.role.value}] {a.status}: {a.summary or '(sem resumo)'}")
        return "\n".join(lines)
    if op == "stop_agent":
        if not name:
            return "[agents_graph] stop_agent exige 'name'."
        return runtime.stop(name)
    if op == "view_agent_graph":
        return runtime.view()
    if op == "agent_finish":
        n = runtime.finish_agent(
            ctx.agent_name, summary=summary, outcome=outcome, findings=findings
        )
        if n < 0:
            return (
                f"[agents_graph] {ctx.agent_name} nao e um sub-agente despachado; "
                "o orchestrator deve usar `finish`."
            )
        return f"[agents_graph] agente {ctx.agent_name} encerrado (findings: {n})"
    return (
        f"[agents_graph] operation desconhecida: {operation!r} (use create_agent|"
        "send_message_to_agent|wait_for_agents|stop_agent|view_agent_graph|agent_finish)."
    )
