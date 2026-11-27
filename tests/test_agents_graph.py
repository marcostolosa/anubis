"""Testes do Graph of Agents (spawn/coordenação) com o loop mockado - fase 2."""

from __future__ import annotations

from pathlib import Path

import pytest

from anubis.config.settings import Settings
from anubis.core import orchestration
from anubis.core.orchestration import AgentRuntime
from anubis.graph.models import AttemptOutcome
from anubis.graph.store import GraphStore
from anubis.llm.gateway import LLMGateway
from anubis.tools.builtin.agents_graph import agents_graph
from anubis.tools.context import ToolContext, reset_context, set_context


def _fake_loop(
    agent,
    goal,
    settings,
    *,
    llm_lock=None,
    should_stop=None,
    inbox=None,
    events=None,
    poll_inbox=None,
    on_turn=None,
):
    """Simula um worker: escreve no grafo e encerra via agent_finish (sem LLM)."""
    from anubis.tools.context import current_context

    ctx = current_context()
    assert ctx.store is not None and ctx.runtime is not None
    ctx.store.add_asset("host", "10.0.0.1")
    ctx.runtime.finish_agent(
        ctx.agent_name,
        summary=f"ok:{ctx.agent_name}",
        outcome="success",
        findings=[{"title": "porta 80 aberta", "severity": "low"}],
    )
    return 2


@pytest.fixture
def _runtime(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(orchestration, "run_agent_loop", _fake_loop)
    store = GraphStore.create(tmp_path, "run-ag", target="http://alvo")
    root_ctx = ToolContext(store=store, agent_name="orchestrator")
    settings = Settings(require_authorization=False)
    runtime = AgentRuntime(
        gateway=LLMGateway(settings.llm),
        settings=settings,
        scope_text="(lab)",
        store=store,
        root_ctx=root_ctx,
        max_workers=2,
    )
    root_ctx.runtime = runtime
    return runtime, store, root_ctx


def test_create_e_wait_grava_resultado_no_grafo(_runtime) -> None:
    runtime, store, root_ctx = _runtime
    name = runtime.create_agent("recon", "enumerar superfície")
    assert name == "recon-1"

    done = runtime.wait_for()
    runtime.shutdown()

    assert len(done) == 1
    assert done[0].status == "done"
    assert done[0].summary == "ok:recon-1"
    # worker escreveu o asset e o attempt no dual-graph
    assert any(a.value == "10.0.0.1" for a in store.graph.assets.values())
    assert len(store.graph.attempts) == 1
    assert store.graph.attempts[0].outcome is AttemptOutcome.SUCCESS
    assert store.graph.attempts[0].agent == "recon-1"
    # finding propagado ao contexto raiz e ao grafo
    assert len(root_ctx.findings) == 1
    assert root_ctx.findings[0].title == "porta 80 aberta"
    assert len(store.graph.findings) == 1
    # o intent do agente foi fechado
    intent = store.graph.intents[done[0].intent_id]
    assert intent.status.value == "done"
    assert intent.agent == "recon-1"


def test_send_e_stop_em_agente_desconhecido(_runtime) -> None:
    runtime, _store, _root = _runtime
    assert "desconhecido" in runtime.send_message("fantasma", "oi")
    assert "desconhecido" in runtime.stop("fantasma")


def test_tool_agents_graph_despacha_via_contexto(_runtime) -> None:
    runtime, _store, root_ctx = _runtime
    token = set_context(root_ctx)
    try:
        out = agents_graph(operation="create_agent", role="recon", task="enumerar")
        assert "agente criado" in out
        runtime.wait_for()
        view = agents_graph(operation="view_agent_graph")
        assert "recon-1" in view
    finally:
        reset_context(token)
    runtime.shutdown()


def test_tool_agents_graph_sem_runtime() -> None:
    ctx = ToolContext()  # sem runtime (modo single-agent)
    token = set_context(ctx)
    try:
        out = agents_graph(operation="create_agent", role="recon", task="x")
        assert "runtime indisponivel" in out
    finally:
        reset_context(token)


def test_create_agent_role_invalido_nao_despacha(_runtime) -> None:
    runtime, store, _root = _runtime
    with pytest.raises(ValueError, match="role invalido"):
        runtime.create_agent("ninja", "fazer algo")
    # orchestrator tambem nao pode ser despachado como worker
    with pytest.raises(ValueError, match="role invalido"):
        runtime.create_agent("orchestrator", "planejar")
    assert store.graph.intents == {}  # nada despachado


def test_tool_create_agent_so_pelo_orchestrator(_runtime) -> None:
    runtime, _store, root_ctx = _runtime
    worker_ctx = ToolContext(store=root_ctx.store, runtime=runtime, agent_name="recon-1")
    token = set_context(worker_ctx)
    try:
        out = agents_graph(operation="create_agent", role="recon", task="x")
        assert "apenas o orchestrator" in out
    finally:
        reset_context(token)
    runtime.shutdown()


def test_finish_agent_chamador_nao_despachado_nao_grava_attempt(_runtime) -> None:
    runtime, store, _root = _runtime
    n = runtime.finish_agent("orchestrator", summary="x", outcome="success")
    assert n == -1
    assert store.graph.attempts == []


def test_worker_sem_agent_finish_marca_intent_failed(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # loop que NAO chama agent_finish (simula estouro de budget / sem acao)
    def loop_sem_finish(
        agent,
        goal,
        settings,
        *,
        llm_lock=None,
        should_stop=None,
        inbox=None,
        events=None,
        poll_inbox=None,
        on_turn=None,
    ):
        return 0

    monkeypatch.setattr(orchestration, "run_agent_loop", loop_sem_finish)
    store = GraphStore.create(tmp_path, "run-nf", target="http://alvo")
    root_ctx = ToolContext(store=store, agent_name="orchestrator")
    settings = Settings(require_authorization=False)
    runtime = AgentRuntime(
        gateway=LLMGateway(settings.llm),
        settings=settings,
        scope_text="(lab)",
        store=store,
        root_ctx=root_ctx,
        max_workers=1,
    )
    root_ctx.runtime = runtime
    runtime.create_agent("recon", "enumerar")
    done = runtime.wait_for()
    runtime.shutdown()

    assert done[0].status == "incomplete"
    intent = store.graph.intents[done[0].intent_id]
    assert intent.status.value == "failed"
    # um Attempt inconclusive foi registrado (nao superestima cobertura)
    assert len(store.graph.attempts) == 1
    assert store.graph.attempts[0].outcome is AttemptOutcome.INCONCLUSIVE
