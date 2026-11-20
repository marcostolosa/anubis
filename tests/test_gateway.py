"""Testes do LLMGateway: failover entre modelos, contabilidade de tokens e budget."""

from __future__ import annotations

import json
from types import SimpleNamespace

import litellm
import pytest

from anubis.config.settings import LLMSettings
from anubis.llm.gateway import BudgetExceededError, LLMError, LLMGateway
from anubis.llm.subscription import SubscriptionResult


def _fake_response(content: str = "ok", prompt: int = 10, completion: int = 5, tool_calls=None):
    message = SimpleNamespace(content=content, tool_calls=tool_calls or [])
    return SimpleNamespace(
        choices=[SimpleNamespace(message=message)],
        usage=SimpleNamespace(prompt_tokens=prompt, completion_tokens=completion),
    )


def test_failover_cai_para_o_proximo_modelo(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []

    def fake_completion(model: str, messages, **kwargs):
        calls.append(model)
        if model == "prov/m1":
            raise RuntimeError("rate limit")
        return _fake_response(content="segundo modelo")

    monkeypatch.setattr(litellm, "completion", fake_completion)
    gw = LLMGateway(LLMSettings(model="prov/m1", fallback_models=["prov/m2"], token_budget=10_000))

    resp = gw.complete([{"role": "user", "content": "oi"}])

    assert calls == ["prov/m1", "prov/m2"]
    assert resp.model == "prov/m2"
    assert resp.content == "segundo modelo"
    assert gw.spent_tokens == 15  # 10 + 5


def test_todos_os_modelos_falham_levanta_llmerror(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_completion(model: str, messages, **kwargs):
        raise RuntimeError("provedor fora do ar")

    monkeypatch.setattr(litellm, "completion", fake_completion)
    gw = LLMGateway(LLMSettings(model="prov/m1", fallback_models=["prov/m2"]))

    with pytest.raises(LLMError):
        gw.complete([{"role": "user", "content": "oi"}])


def test_erro_nao_recuperavel_propaga_sem_failover(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []

    def fake_completion(model: str, messages, **kwargs):
        calls.append(model)
        raise TypeError("kwarg inválido")  # bug do chamador, não erro de provedor

    monkeypatch.setattr(litellm, "completion", fake_completion)
    gw = LLMGateway(LLMSettings(model="prov/m1", fallback_models=["prov/m2"]))

    with pytest.raises(TypeError):
        gw.complete([{"role": "user", "content": "oi"}])
    assert calls == ["prov/m1"]  # não tentou o fallback (não mascarou o bug)


def test_tokens_acumulam_entre_chamadas(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(litellm, "completion", lambda model, messages, **k: _fake_response())
    gw = LLMGateway(LLMSettings(model="prov/m1", token_budget=10_000))

    gw.complete([{"role": "user", "content": "a"}])
    gw.complete([{"role": "user", "content": "b"}])

    assert gw.spent_tokens == 30
    assert gw.budget_exceeded() is False


def test_budget_excedido_recusa_chamada(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(litellm, "completion", lambda model, messages, **k: _fake_response())
    gw = LLMGateway(LLMSettings(model="prov/m1", token_budget=20))

    gw.complete([{"role": "user", "content": "a"}])  # gasta 15
    gw.complete([{"role": "user", "content": "b"}])  # gasta 15 → 30 >= 20

    assert gw.budget_exceeded() is True
    with pytest.raises(BudgetExceededError):
        gw.complete([{"role": "user", "content": "c"}])


def test_normaliza_tool_calls(monkeypatch: pytest.MonkeyPatch) -> None:
    tc = SimpleNamespace(
        id="call_1",
        function=SimpleNamespace(name="shell", arguments=json.dumps({"command": "id"})),
    )
    def fake(model, messages, **k):
        return _fake_response(content=None, tool_calls=[tc])

    monkeypatch.setattr(litellm, "completion", fake)
    gw = LLMGateway(LLMSettings(model="prov/m1"))

    resp = gw.complete([{"role": "user", "content": "roda id"}])

    assert resp.content == ""
    assert len(resp.tool_calls) == 1
    assert resp.tool_calls[0].name == "shell"
    assert json.loads(resp.tool_calls[0].arguments) == {"command": "id"}


def test_backend_assinatura_reutiliza_contrato_do_gateway(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: dict[str, object] = {}

    def fake_subscription(backend, messages, **kwargs):
        captured.update(backend=backend, messages=messages, **kwargs)
        return SubscriptionResult(
            content="",
            tool_calls=[{"id": "c1", "name": "finish", "arguments": '{"summary": "ok"}'}],
            input_tokens=8,
            output_tokens=4,
        )

    monkeypatch.setattr("anubis.llm.gateway.complete_with_subscription", fake_subscription)
    gw = LLMGateway(LLMSettings(backend="codex", subscription_model="gpt-codex"))

    resp = gw.complete(
        [{"role": "user", "content": "termine"}],
        tools=[{"type": "function", "function": {"name": "finish"}}],
        tool_choice="auto",
    )

    assert captured["backend"] == "codex"
    assert captured["model"] == "gpt-codex"
    assert resp.model == "codex-subscription/gpt-codex"
    assert resp.tool_calls[0].name == "finish"
    assert gw.spent_tokens == 12
