"""Tool `graph_tools` - leitura/escrita do dual-graph pelos agentes (fase 2).

Uma unica tool com ``operation`` (estilo despacho) sobre o
:class:`~anubis.graph.store.GraphStore` ativo no :class:`ToolContext`:

- ``add_asset``    - registra um asset (host/service/endpoint/param/credential).
- ``add_edge``     - liga dois assets por uma relacao.
- ``add_tarefa``   - registra uma tarefa no exploration graph.
- ``record_result``- grava o resultado de uma tentativa do agente corrente.
- ``mark_coverage``- marca cobertura de uma superficie/tecnica.
- ``get_coverage`` - devolve o resumo do coverage ledger.
- ``view``         - resumo textual do grafo.
"""

from __future__ import annotations

from anubis.tools.base import tool
from anubis.tools.context import current_context


@tool(
    "graph_tools",
    "Le/escreve o dual-graph do scan (assets, tarefas, resultados, cobertura).",
)
def graph_tools(
    operation: str,
    *,
    kind: str = "endpoint",
    value: str = "",
    attributes: dict[str, str] | None = None,
    in_scope: bool = True,
    source: str = "",
    target: str = "",
    relation: str = "related",
    role: str = "recon",
    objective: str = "",
    task: str = "",
    tarefa_id: str = "",
    summary: str = "",
    outcome: str = "inconclusive",
    asset_ids: list[str] | None = None,
    finding_ids: list[str] | None = None,
    key: str = "",
    category: str = "",
    note: str = "",
    covered: bool = True,
) -> str:
    ctx = current_context()
    store = ctx.store
    if store is None:
        return "[graph_tools] grafo indisponivel nesta sessao (modo single-agent)."

    op = operation.strip().lower()
    if op == "add_asset":
        if not value:
            return "[graph_tools] add_asset exige 'value'."
        asset = store.add_asset(kind, value, attributes=attributes, in_scope=in_scope)
        return f"[graph_tools] asset {asset.id} [{asset.kind.value}] {asset.value}"
    if op == "add_edge":
        if not source or not target:
            return "[graph_tools] add_edge exige 'source' e 'target'."
        edge = store.add_edge(source, target, relation)
        return f"[graph_tools] edge {edge.source} -{edge.relation}-> {edge.target}"
    if op == "add_tarefa":
        # Robusto a confusao de parametro: o objetivo pode vir em objective/task/
        # summary. Se faltar de vez, DERIVA do papel+alvo em vez de recusar e deixar
        # o master em loop (o scan nao pode travar so porque faltou um campo).
        obj = (objective or task or summary).strip()
        tgt = (target or value).strip()
        if not obj:
            obj = f"{role}: enumerar e testar {tgt or store.graph.target or 'o alvo'}"
        tarefa = store.add_tarefa(role, obj, target=tgt)
        return f"[graph_tools] tarefa {tarefa.id} [{tarefa.role}] {tarefa.objective}"
    if op == "record_result":
        attempt = store.record_attempt(
            agent=ctx.agent_name,
            tarefa_id=tarefa_id or None,
            summary=summary,
            outcome=outcome,
            asset_ids=asset_ids,
            finding_ids=finding_ids,
        )
        return (
            f"[graph_tools] resultado {attempt.id} ({attempt.outcome.value}) "
            f"por {ctx.agent_name}"
        )
    if op == "mark_coverage":
        if not key:
            return "[graph_tools] mark_coverage exige 'key'."
        entry = store.mark_coverage(
            key, category=category, target=target, covered=covered, note=note
        )
        state = "coberto" if entry.covered else "pendente"
        return f"[graph_tools] cobertura {entry.key}: {state}"
    if op == "get_coverage":
        cov = store.coverage_summary()
        return (
            f"[graph_tools] cobertura {cov['covered']}/{cov['total']} "
            f"({cov['pending']} pendente)"
        )
    if op == "view":
        return store.view()
    return (
        f"[graph_tools] operation desconhecida: {operation!r} "
        "(use add_asset|add_edge|add_tarefa|record_result|mark_coverage|get_coverage|view)."
    )
