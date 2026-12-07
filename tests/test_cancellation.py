"""Testes de cancelamento/encerramento (C-001, C-004) e deadline de parede (C-003).

Antes: abortar nao propagava aos workers (o teardown bloqueava ate cada worker
terminar sozinho) e nao havia teto de wall-clock. Aqui garantimos que shutdown
sinaliza parada, nao bloqueia, e mata o sandbox quando um worker fica preso; e que
o deadline de parede encerra o agente.
"""

from __future__ import annotations

import threading
import time
from pathlib import Path
from types import SimpleNamespace

import anubis.core.orchestration as orch
from anubis.agents.roles import Role
from anubis.config.settings import LLMSettings, Settings
from anubis.core.orchestration import AgentRuntime, SpawnedAgent, run_agent_loop
from anubis.graph.store import GraphStore
from anubis.llm.gateway import LLMGateway, LLMResponse
from anubis.tools.context import ToolContext


class _FakeSandbox:
    def __init__(self) -> None:
        self.stopped = False

    def stop(self) -> None:
        self.stopped = True


class _RecordingEvents:
    def __init__(self) -> None:
        self.events: list[tuple[str, dict]] = []

    def emit(self, kind: str, **data) -> None:
        self.events.append((kind, data))

    def bind(self, _name: str) -> _RecordingEvents:
        return self


def _runtime(tmp_path: Path, sandbox: _FakeSandbox | None = None) -> AgentRuntime:
    store = GraphStore.create(tmp_path, "run-test", target="x")
    ctx = ToolContext(sandbox=sandbox)
    return AgentRuntime(
        gateway=LLMGateway(LLMSettings()),
        settings=Settings(runs_dir=tmp_path),
        scope_text="",
        store=store,
        root_ctx=ctx,
        max_workers=2,
    )


def test_phase_changed_avanca_sem_regredir(tmp_path: Path) -> None:
    """O-006: phase_changed dispara ao entrar numa fase mais avancada, sem regredir."""
    rec = _RecordingEvents()
    store = GraphStore.create(tmp_path, "run-phase", target="x")
    runtime = AgentRuntime(
        gateway=LLMGateway(LLMSettings()),
        settings=Settings(runs_dir=tmp_path),
        scope_text="",
        store=store,
        root_ctx=ToolContext(),
        events=rec,  # type: ignore[arg-type]
    )
    runtime._maybe_advance_phase(Role.RECON)       # fase 0 (recon)
    runtime._maybe_advance_phase(Role.EXPLOIT)     # fase 1 (exploit)
    runtime._maybe_advance_phase(Role.RECON)       # ja passou: nao regride nem repete
    runtime._maybe_advance_phase(Role.POST_EXPLOIT)  # fase 2
    runtime.shutdown(timeout=1)

    phases = [d["phase"] for k, d in rec.events if k == "phase_changed"]
    assert phases == ["recon", "exploit", "post-exploit"]


def test_wall_clock_deadline_encerra_o_agente() -> None:
    """C-003: estourado o deadline, o loop para sem nem chamar o LLM."""
    # Relogio controlado: 1a leitura (calculo do deadline) = 0; depois ja passou.
    seq = iter([0.0] + [10_000.0] * 100)
    orig = orch.time.monotonic
    orch.time.monotonic = lambda: next(seq)  # type: ignore[assignment]
    try:
        gw_calls = {"n": 0}

        class _GW:
            def budget_exceeded(self) -> bool:
                return False

            def complete(self, *a, **k) -> LLMResponse:
                gw_calls["n"] += 1
                return LLMResponse(content="", model="m")

        agent = SimpleNamespace(
            instructions="sys", gateway=_GW(), openai_tools=lambda: []
        )
        settings = SimpleNamespace(llm=SimpleNamespace(turn_budget=200, wall_clock_budget_s=10))

        turns = run_agent_loop(agent, "goal", settings)  # type: ignore[arg-type]

        assert turns == 0
        assert gw_calls["n"] == 0  # nao chegou a chamar o LLM: deadline ja estourou
    finally:
        orch.time.monotonic = orig  # type: ignore[assignment]


def test_shutdown_sinaliza_stop_e_nao_bloqueia(tmp_path: Path) -> None:
    """C-001: shutdown seta _stop em todos os workers e nao espera indefinidamente."""
    runtime = _runtime(tmp_path)
    spawned = SpawnedAgent(name="w1", role=Role.RECON, task="x")
    started = threading.Event()

    def work() -> None:
        started.set()
        # Worker 'bem-comportado': sai assim que _stop for sinalizado.
        spawned._stop.wait(timeout=10)

    spawned.future = runtime._executor.submit(work)
    with runtime._lock:
        runtime._agents["w1"] = spawned
    assert started.wait(2)

    t0 = time.monotonic()
    runtime.shutdown(timeout=5)
    elapsed = time.monotonic() - t0

    assert spawned._stop.is_set()  # parada foi sinalizada
    assert elapsed < 3  # nao esperou os 10s do worker


def test_shutdown_mata_sandbox_se_worker_fica_preso(tmp_path: Path) -> None:
    """C-004: worker preso numa chamada bloqueante -> shutdown para o sandbox."""
    sb = _FakeSandbox()
    runtime = _runtime(tmp_path, sandbox=sb)
    spawned = SpawnedAgent(name="w1", role=Role.RECON, task="x")
    release = threading.Event()

    def work() -> None:
        release.wait(timeout=30)  # ignora _stop (simula shell/LLM em andamento)

    spawned.future = runtime._executor.submit(work)
    with runtime._lock:
        runtime._agents["w1"] = spawned

    try:
        runtime.shutdown(timeout=1)
        assert sb.stopped is True  # matou o sandbox em vez de esperar
    finally:
        release.set()  # libera a thread para nao vazar
