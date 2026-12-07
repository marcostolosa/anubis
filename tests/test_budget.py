"""Budget de tokens: 0 (padrao) = sem limite; so vale se o usuario definir."""

from __future__ import annotations

from anubis.config.settings import LLMSettings
from anubis.llm.gateway import LLMGateway


def test_sem_budget_por_padrao() -> None:
    gw = LLMGateway(LLMSettings())
    assert gw.settings.token_budget == 0
    gw._spent_tokens = 10_000_000
    assert gw.budget_exceeded() is False  # 0 = ilimitado


def test_budget_so_vale_se_definido() -> None:
    gw = LLMGateway(LLMSettings(token_budget=1000))
    gw._spent_tokens = 999
    assert gw.budget_exceeded() is False
    gw._spent_tokens = 1000
    assert gw.budget_exceeded() is True
