"""Backends de assinatura: contrato estruturado, isolamento e status sanitizado."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from anubis.llm import subscription


def _completed(command: list[str], stdout: str = "", stderr: str = "", code: int = 0):
    return subprocess.CompletedProcess(command, code, stdout=stdout, stderr=stderr)


def test_codex_usa_login_local_e_normaliza_tool_call(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: dict[str, object] = {}

    monkeypatch.setattr(subscription.shutil, "which", lambda name: f"/bin/{name}")

    def fake_run(command, **kwargs):
        captured.update(command=command, **kwargs)
        output_path = Path(command[command.index("--output-last-message") + 1])
        output_path.write_text(
            json.dumps(
                {
                    "content": "",
                    "tool_calls": [
                        {"id": "c1", "name": "shell", "arguments": {"command": "id"}}
                    ],
                }
            ),
            encoding="utf-8",
        )
        event = json.dumps({"usage": {"input_tokens": 12, "output_tokens": 3}})
        return _completed(command, stdout=event)

    monkeypatch.setattr(subscription.subprocess, "run", fake_run)
    monkeypatch.setenv("OPENAI_API_KEY", "não-vazar")
    monkeypatch.setenv("OPENAI_BASE_URL", "https://api.example.test")

    result = subscription.complete_with_subscription(
        "codex",
        [{"role": "user", "content": "rode id"}],
        tools=[{"type": "function", "function": {"name": "shell", "parameters": {}}}],
    )

    command = captured["command"]
    assert "--ephemeral" in command
    assert "--sandbox" in command and "read-only" in command
    assert captured["env"].get("OPENAI_API_KEY") is None
    assert captured["env"].get("OPENAI_BASE_URL") is None
    assert json.loads(result.tool_calls[0]["arguments"]) == {"command": "id"}
    assert (result.input_tokens, result.output_tokens) == (12, 3)


def test_claude_desliga_tools_e_extrai_structured_output(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: dict[str, object] = {}
    monkeypatch.setattr(subscription.shutil, "which", lambda name: f"/bin/{name}")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "não-vazar")
    monkeypatch.setenv("ANTHROPIC_AUTH_TOKEN", "não-vazar")
    monkeypatch.setenv("ANTHROPIC_BASE_URL", "https://api.example.test")

    def fake_run(command, **kwargs):
        captured.update(command=command, **kwargs)
        payload = {
            "structured_output": {"content": "feito", "tool_calls": []},
            "usage": {"input_tokens": 7, "output_tokens": 2},
        }
        return _completed(command, stdout=json.dumps(payload))

    monkeypatch.setattr(subscription.subprocess, "run", fake_run)

    result = subscription.complete_with_subscription(
        "claude", [{"role": "user", "content": "oi"}]
    )

    command = captured["command"]
    assert command[command.index("--tools") + 1] == ""
    assert "--safe-mode" in command
    assert captured["env"].get("ANTHROPIC_API_KEY") is None
    assert captured["env"].get("ANTHROPIC_AUTH_TOKEN") is None
    assert captured["env"].get("ANTHROPIC_BASE_URL") is None
    assert result.content == "feito"
    assert (result.input_tokens, result.output_tokens) == (7, 2)


def test_status_claude_nao_retorna_dados_pessoais(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(subscription.shutil, "which", lambda name: f"/bin/{name}")
    payload = {
        "loggedIn": True,
        "authMethod": "claude.ai",
        "subscriptionType": "pro",
        "email": "segredo@example.test",
        "orgId": "org-secreta",
    }
    monkeypatch.setattr(
        subscription.subprocess,
        "run",
        lambda command, **kwargs: _completed(command, stdout=json.dumps(payload)),
    )

    status = subscription.auth_status("claude")

    assert status == {
        "backend": "claude",
        "installed": True,
        "logged_in": True,
        "auth_method": "claude.ai",
        "plan": "pro",
    }


def test_erro_do_cli_nao_vira_resposta_vazia(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(subscription.shutil, "which", lambda name: f"/bin/{name}")
    monkeypatch.setattr(
        subscription.subprocess,
        "run",
        lambda command, **kwargs: _completed(command, stderr="faça login", code=1),
    )

    with pytest.raises(subscription.SubscriptionCLIError, match="faça login"):
        subscription.complete_with_subscription(
            "claude", [{"role": "user", "content": "oi"}]
        )


def test_erro_codex_e_reportado_antes_de_parsear_arquivo_vazio(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(subscription.shutil, "which", lambda name: f"/bin/{name}")

    def fake_run(command, **kwargs):
        output_path = Path(command[command.index("--output-last-message") + 1])
        output_path.write_text("", encoding="utf-8")
        return _completed(command, stderr="login necessário", code=1)

    monkeypatch.setattr(subscription.subprocess, "run", fake_run)

    with pytest.raises(subscription.SubscriptionCLIError, match="login necessário"):
        subscription.complete_with_subscription(
            "codex", [{"role": "user", "content": "oi"}]
        )


def test_timeout_do_cli_vira_erro_do_backend(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(subscription.shutil, "which", lambda name: f"/bin/{name}")

    def fake_run(command, **kwargs):
        raise subprocess.TimeoutExpired(command, kwargs["timeout"])

    monkeypatch.setattr(subscription.subprocess, "run", fake_run)

    with pytest.raises(subscription.SubscriptionCLIError, match="timeout de 9s"):
        subscription.complete_with_subscription(
            "claude", [{"role": "user", "content": "oi"}], timeout=9
        )


def test_status_com_timeout_falha_fechado(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(subscription.shutil, "which", lambda name: f"/bin/{name}")

    def fake_run(command, **kwargs):
        raise subprocess.TimeoutExpired(command, kwargs["timeout"])

    monkeypatch.setattr(subscription.subprocess, "run", fake_run)

    assert subscription.auth_status("codex") == {
        "backend": "codex",
        "installed": True,
        "logged_in": False,
        "status_error": True,
    }


def test_schema_limita_uma_acao_por_turno() -> None:
    schema = subscription._response_schema([])

    assert schema["properties"]["tool_calls"]["maxItems"] == 1
