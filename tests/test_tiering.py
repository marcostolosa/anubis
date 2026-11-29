"""Testes de model tiering (P-004): papeis baratos usam o cheap_model."""

from __future__ import annotations

import anubis.tools.builtin  # noqa: F401 - registra as tools no catalogo
from anubis.agents.factory import build_agent
from anubis.agents.roles import Role
from anubis.config.settings import LLMSettings
from anubis.llm.gateway import LLMGateway


def test_reporter_roteia_para_cheap_model() -> None:
    gw = LLMGateway(LLMSettings(model="frontier/opus", cheap_model="cheap/haiku"))
    rep = build_agent(Role.REPORTER, gw, scope_text="", tool_names=("thinking", "finish"))
    assert rep.model == "cheap/haiku"


def test_worker_frontier_nao_usa_cheap() -> None:
    gw = LLMGateway(LLMSettings(model="frontier/opus", cheap_model="cheap/haiku"))
    recon = build_agent(Role.RECON, gw, scope_text="", tool_names=("thinking", "shell"))
    assert recon.model is None  # recon raciocina: fica no frontier


def test_sem_cheap_model_tudo_no_principal() -> None:
    gw = LLMGateway(LLMSettings(model="frontier/opus"))  # cheap_model nao definido
    rep = build_agent(Role.REPORTER, gw, scope_text="", tool_names=("thinking", "finish"))
    assert rep.model is None
