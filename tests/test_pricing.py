"""Testes da estimativa de custo (O-002)."""

from __future__ import annotations

from anubis.llm.pricing import estimate_cost, price_for


def test_estimate_cost_opus() -> None:
    # 1M input + 1M output em opus = 15 + 75 = 90 USD
    assert estimate_cost("anthropic/claude-opus-4-5", 1_000_000, 1_000_000) == 90.0


def test_estimate_cost_haiku_mais_barato_que_opus() -> None:
    opus = estimate_cost("anthropic/claude-opus-4-5", 500_000, 500_000)
    haiku = estimate_cost("anthropic/claude-haiku", 500_000, 500_000)
    assert 0 < haiku < opus


def test_modelo_desconhecido_custo_zero() -> None:
    assert estimate_cost("prov/desconhecido", 1_000_000, 1_000_000) == 0.0
    assert price_for("prov/desconhecido") is None
