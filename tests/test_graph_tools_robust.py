"""add_tarefa robusto: o master nao pode travar num loop por falta de 'objective'.

Bug visto em producao: o master chamou add_tarefa com role+target+value mas sem
objective; a tool recusava seco e ele repetia os mesmos args 10+ vezes, sem
despachar. Agora a tool aceita objective/task/summary e, se faltar, deriva.
"""

from __future__ import annotations

from pathlib import Path

from anubis.graph.store import GraphStore
from anubis.tools.builtin.graph_tools import graph_tools
from anubis.tools.context import ToolContext, reset_context, set_context


def _ctx(tmp_path: Path) -> tuple[ToolContext, GraphStore]:
    store = GraphStore.create(tmp_path, "r", target="10.129.247.123")
    return ToolContext(store=store, agent_name="orchestrator"), store


def test_add_tarefa_sem_objective_nao_trava(tmp_path: Path) -> None:
    ctx, store = _ctx(tmp_path)
    tok = set_context(ctx)
    try:
        out = graph_tools(
            "add_tarefa", role="recon", target="10.129.247.123", value="10.129.247.123"
        )
        assert "tarefa" in out and "exige" not in out  # criou, nao recusou
        assert len(store.graph.tarefas) == 1
        t = next(iter(store.graph.tarefas.values()))
        assert t.role == "recon"
        assert t.objective  # objetivo nao-vazio (derivado do papel+alvo)
    finally:
        reset_context(tok)


def test_add_tarefa_aceita_task_ou_summary(tmp_path: Path) -> None:
    ctx, store = _ctx(tmp_path)
    tok = set_context(ctx)
    try:
        graph_tools("add_tarefa", role="exploit", task="testar SQLi no login")
        graph_tools("add_tarefa", role="recon", summary="enumerar SMB em 445")
        objs = [t.objective for t in store.graph.tarefas.values()]
        assert any("SQLi" in o for o in objs)
        assert any("SMB" in o for o in objs)
    finally:
        reset_context(tok)


def test_add_tarefa_prioriza_objective(tmp_path: Path) -> None:
    ctx, store = _ctx(tmp_path)
    tok = set_context(ctx)
    try:
        graph_tools("add_tarefa", role="recon", objective="nmap full TCP", task="ignorado")
        t = next(iter(store.graph.tarefas.values()))
        assert t.objective == "nmap full TCP"
    finally:
        reset_context(tok)
