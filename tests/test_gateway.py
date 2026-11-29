"""Testes do LLMGateway: failover entre modelos, contabilidade de tokens e budget."""

from __future__ import annotations

import json
from types import SimpleNamespace

import litellm
import pytest

from anubis.config.settings import LLMSettings
from anubis.llm.gateway import (
    BudgetExceededError,
    LLMError,
    LLMGateway,
    apply_prompt_caching,
)
from anubis.llm.subscription import SubscriptionResult


def _fake_response(
    content: str = "ok", prompt: int = 10, completion: int = 5, tool_calls=None, cached: int = 0
):
    message = SimpleNamespace(content=content, tool_calls=tool_calls or [])
    return SimpleNamespace(
        choices=[SimpleNamespace(message=message)],
        usage=SimpleNamespace(
            prompt_tokens=prompt, completion_tokens=completion, cache_read_input_tokens=cached
        ),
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


def test_max_concurrency_limita_chamadas_simultaneas(monkeypatch: pytest.MonkeyPatch) -> None:
    """P-007: max_concurrency limita quantas chamadas de LLM correm ao mesmo tempo."""
    import threading
    import time

    state = {"cur": 0, "max": 0}
    lk = threading.Lock()

    def fake(model, messages, **k):
        with lk:
            state["cur"] += 1
            state["max"] = max(state["max"], state["cur"])
        time.sleep(0.02)
        with lk:
            state["cur"] -= 1
        return _fake_response()

    monkeypatch.setattr(litellm, "completion", fake)
    gw = LLMGateway(LLMSettings(model="prov/m1", token_budget=10_000_000, max_concurrency=2))

    threads = [
        threading.Thread(target=lambda: gw.complete([{"role": "user", "content": "x"}]))
        for _ in range(8)
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert state["max"] <= 2  # nunca mais de 2 chamadas em voo


def test_resposta_malformada_aciona_failover(monkeypatch: pytest.MonkeyPatch) -> None:
    """C-008: resposta em formato inesperado vira failover, nao 'sem acao' silencioso."""
    calls: list[str] = []

    def fake(model, messages, **k):
        calls.append(model)
        if model == "prov/m1":
            return SimpleNamespace(choices=[])  # malformada: sem choices
        return _fake_response(content="segundo ok")

    monkeypatch.setattr(litellm, "completion", fake)
    gw = LLMGateway(
        LLMSettings(model="prov/m1", fallback_models=["prov/m2"], token_budget=10_000)
    )
    resp = gw.complete([{"role": "user", "content": "x"}])
    assert calls == ["prov/m1", "prov/m2"]
    assert resp.content == "segundo ok"
    assert resp.malformed is False


def test_todas_malformadas_levanta_llmerror(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        litellm, "completion", lambda model, messages, **k: SimpleNamespace(choices=[])
    )
    gw = LLMGateway(LLMSettings(model="prov/m1", fallback_models=["prov/m2"]))
    with pytest.raises(LLMError):
        gw.complete([{"role": "user", "content": "x"}])


def test_usage_breakdown_acumula(monkeypatch: pytest.MonkeyPatch) -> None:
    """O-002: o gateway acumula input/output/cache separados para a telemetria."""
    monkeypatch.setattr(
        litellm,
        "completion",
        lambda model, messages, **k: _fake_response(prompt=10, completion=5, cached=3),
    )
    gw = LLMGateway(LLMSettings(model="prov/m1", token_budget=10_000))
    gw.complete([{"role": "user", "content": "a"}])
    gw.complete([{"role": "user", "content": "b"}])
    u = gw.usage
    assert u["input_tokens"] == 20
    assert u["output_tokens"] == 10
    assert u["cached_tokens"] == 6
    assert u["total_tokens"] == 30


def test_complete_usa_model_override(monkeypatch: pytest.MonkeyPatch) -> None:
    """P-004: o override de model roteia a chamada (ex.: REPORTER -> cheap_model)."""
    captured: dict[str, object] = {}

    def fake(model, messages, **k):
        captured["model"] = model
        return _fake_response()

    monkeypatch.setattr(litellm, "completion", fake)
    gw = LLMGateway(LLMSettings(model="frontier/opus", token_budget=10_000))
    gw.complete([{"role": "user", "content": "x"}], model="cheap/haiku")
    assert captured["model"] == "cheap/haiku"


def test_budget_atomico_limita_overshoot_em_paralelo(monkeypatch: pytest.MonkeyPatch) -> None:
    """C-005: com reserva sob lock, N workers em paralelo nao estouram o budget por N."""
    import threading

    monkeypatch.setattr(litellm, "completion", lambda model, messages, **k: _fake_response())
    gw = LLMGateway(LLMSettings(model="prov/m1", token_budget=20))

    results: list[str] = []
    rlock = threading.Lock()

    def worker() -> None:
        try:
            gw.complete([{"role": "user", "content": "x"}])
            with rlock:
                results.append("ok")
        except BudgetExceededError:
            with rlock:
                results.append("budget")

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    # Sem a reserva (check-then-act), os 8 passariam juntos. Com ela, o overshoot
    # fica limitado a ~1 chamada cruzando o teto.
    assert results.count("ok") <= 2
    assert results.count("budget") >= 6


def test_prompt_caching_marca_prefixo_anthropic() -> None:
    """P-001: system prompt e ultima tool ganham cache_control para modelos Anthropic."""
    messages = [
        {"role": "system", "content": "voce e um pentester"},
        {"role": "user", "content": "comece"},
    ]
    tools = [
        {"type": "function", "function": {"name": "shell"}},
        {"type": "function", "function": {"name": "finish"}},
    ]
    out_msgs, out_kwargs = apply_prompt_caching(
        "anthropic/claude-opus-4-5", messages, {"tools": tools}
    )

    # system virou blocos com cache_control no ultimo bloco
    sys_content = out_msgs[0]["content"]
    assert isinstance(sys_content, list)
    assert sys_content[-1]["cache_control"] == {"type": "ephemeral"}
    assert sys_content[-1]["text"] == "voce e um pentester"
    # a ultima tool ganhou cache_control
    assert out_kwargs["tools"][-1]["cache_control"] == {"type": "ephemeral"}
    # a entrada original NAO foi mutada (agentes reusam as mesmas listas)
    assert messages[0]["content"] == "voce e um pentester"
    assert "cache_control" not in tools[-1]


def test_prompt_caching_ignora_modelo_nao_anthropic() -> None:
    messages = [{"role": "system", "content": "x"}]
    kwargs = {"tools": [{"type": "function", "function": {"name": "f"}}]}
    out_msgs, out_kwargs = apply_prompt_caching("openai/gpt-4o", messages, kwargs)
    assert out_msgs is messages  # inalterado
    assert out_kwargs is kwargs


def test_complete_injeta_cache_control_e_captura_cached_tokens(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: dict[str, object] = {}

    def fake_completion(model, messages, **kwargs):
        captured["messages"] = messages
        captured["tools"] = kwargs.get("tools")
        return _fake_response(cached=7)

    monkeypatch.setattr(litellm, "completion", fake_completion)
    gw = LLMGateway(LLMSettings(model="anthropic/claude-opus-4-5", token_budget=10_000))

    resp = gw.complete(
        [{"role": "system", "content": "sys"}, {"role": "user", "content": "oi"}],
        tools=[{"type": "function", "function": {"name": "shell"}}],
    )

    sys_msg = captured["messages"][0]
    assert isinstance(sys_msg["content"], list)
    assert sys_msg["content"][-1]["cache_control"] == {"type": "ephemeral"}
    assert captured["tools"][-1]["cache_control"] == {"type": "ephemeral"}
    assert resp.cached_tokens == 7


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
