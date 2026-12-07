"""Testes dos gerentes de coordenacao (planner/researcher) abaixo do master.

Garantem que os dois gerentes sao papeis validos que o master pode despachar, que
NAO fazem parte da kill chain (nao avancam fase) e que o prompt de persona carrega.
"""

from __future__ import annotations

from pathlib import Path

from anubis.agents.factory import build_agent
from anubis.agents.roles import COORDINATION_ROLES, ROLE_TOOLS, Role
from anubis.config.settings import LLMSettings, Settings
from anubis.core.orchestration import SPAWNABLE_ROLES, AgentRuntime, parse_role
from anubis.graph.store import GraphStore
from anubis.llm.gateway import LLMGateway
from anubis.tools.context import ToolContext


class _RecordingEvents:
    def __init__(self) -> None:
        self.events: list[tuple[str, dict]] = []

    def emit(self, kind: str, **data: object) -> None:
        self.events.append((kind, data))

    def bind(self, _name: str) -> _RecordingEvents:
        return self


def test_gerentes_sao_despachaveis_pelo_master() -> None:
    assert parse_role("planner") is Role.PLANNER
    assert parse_role("researcher") is Role.RESEARCHER
    assert Role.PLANNER in SPAWNABLE_ROLES
    assert Role.RESEARCHER in SPAWNABLE_ROLES
    assert COORDINATION_ROLES == frozenset({Role.PLANNER, Role.RESEARCHER})


def test_gerentes_nao_avancam_a_kill_chain(tmp_path: Path) -> None:
    rec = _RecordingEvents()
    store = GraphStore.create(tmp_path, "run-coord", target="x")
    runtime = AgentRuntime(
        gateway=LLMGateway(LLMSettings()),
        settings=Settings(runs_dir=tmp_path),
        scope_text="",
        store=store,
        root_ctx=ToolContext(),
        events=rec,  # type: ignore[arg-type]
    )
    runtime._maybe_advance_phase(Role.RESEARCHER)
    runtime._maybe_advance_phase(Role.PLANNER)
    runtime.shutdown(timeout=1)
    assert [k for k, _ in rec.events if k == "phase_changed"] == []


def test_prompt_de_persona_e_ferramentas() -> None:
    gw = LLMGateway(LLMSettings())
    planner = build_agent(
        Role.PLANNER, gw, scope_text="example.com", tool_names=ROLE_TOOLS[Role.PLANNER]
    )
    researcher = build_agent(
        Role.RESEARCHER, gw, scope_text="example.com", tool_names=ROLE_TOOLS[Role.RESEARCHER]
    )
    assert "Planejador" in planner.instructions
    assert "30 anos" in planner.instructions
    assert "Pesquisador" in researcher.instructions
    assert "OSINT" in researcher.instructions
    # O planejador nao toca o alvo (sem shell); o pesquisador coleta (com shell).
    assert "shell" not in planner.tools
    assert "shell" in researcher.tools
    # Nenhum dos dois despacha agentes (agents_graph e so do master).
    assert "agents_graph" not in planner.tools
    assert "agents_graph" not in researcher.tools
