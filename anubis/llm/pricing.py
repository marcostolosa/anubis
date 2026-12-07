"""Estimativa de custo em USD a partir do uso de tokens (telemetria, O-002).

Tabela best-effort de preco por milhao de tokens (input/output). Modelo
desconhecido -> custo 0 (a telemetria mostra tokens de qualquer jeito). Os precos
sao aproximados e servem para dar ao operador uma nocao de gasto, nao cobranca.
"""

from __future__ import annotations

#: (input_usd_por_Mtok, output_usd_por_Mtok) por substring do nome do modelo.
#: O match e por substring (case-insensitive), do mais especifico ao mais generico.
_PRICE_TABLE: list[tuple[str, float, float]] = [
    ("claude-opus", 15.0, 75.0),
    ("claude-sonnet", 3.0, 15.0),
    ("claude-haiku", 0.80, 4.0),
    ("gpt-4o-mini", 0.15, 0.60),
    ("gpt-4o", 2.50, 10.0),
    ("o3-mini", 1.10, 4.40),
    ("deepseek", 0.27, 1.10),
    ("gemini-2.5-pro", 1.25, 10.0),
    ("gemini-2.5-flash", 0.30, 2.50),
    ("gemini", 0.30, 2.50),
    ("opus", 15.0, 75.0),
    ("sonnet", 3.0, 15.0),
    ("haiku", 0.80, 4.0),
]


def price_for(model: str) -> tuple[float, float] | None:
    """(input, output) USD/Mtok para o modelo, ou None se desconhecido."""
    m = (model or "").lower()
    for needle, pin, pout in _PRICE_TABLE:
        if needle in m:
            return pin, pout
    return None


def estimate_cost(model: str, input_tokens: int, output_tokens: int) -> float:
    """Custo estimado em USD. 0.0 quando o preco do modelo e desconhecido."""
    price = price_for(model)
    if price is None:
        return 0.0
    pin, pout = price
    return round((input_tokens / 1_000_000) * pin + (output_tokens / 1_000_000) * pout, 4)
