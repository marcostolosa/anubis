"""Configuração local: `.env` explícito e precedência de environment."""

from __future__ import annotations

from pathlib import Path

import pytest

from anubis.config.settings import LLMSettings, SandboxSettings


def test_settings_carregam_dotenv(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("ANUBIS_LLM_BACKEND", raising=False)
    monkeypatch.delenv("ANUBIS_SANDBOX_NETWORK", raising=False)
    (tmp_path / ".env").write_text(
        "ANUBIS_LLM_BACKEND=claude\n"
        "ANUBIS_SANDBOX_NETWORK=isolated-test\n"
        "ANUBIS_SANDBOX_NETWORK_INTERNAL=true\n",
        encoding="utf-8",
    )

    assert LLMSettings().backend == "claude"
    sandbox = SandboxSettings()
    assert sandbox.network == "isolated-test"
    assert sandbox.network_internal is True


def test_environment_tem_precedencia_sobre_dotenv(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".env").write_text("ANUBIS_LLM_BACKEND=claude\n", encoding="utf-8")
    monkeypatch.setenv("ANUBIS_LLM_BACKEND", "codex")

    assert LLMSettings().backend == "codex"
