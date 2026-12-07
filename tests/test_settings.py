"""Configuração local: `.env` explícito e precedência de environment."""

from __future__ import annotations

from pathlib import Path

import pytest

from anubis.config.settings import LLMSettings, SandboxSettings, Settings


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


def test_database_url_default_sem_credencial(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """O default nao embute credencial: vem vazio (deve ser definido via env)."""
    monkeypatch.chdir(tmp_path)  # evita o .env do repo
    monkeypatch.delenv("ANUBIS_DATABASE_URL", raising=False)
    assert Settings().database_url == ""


def test_database_url_vem_do_environment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """ANUBIS_DATABASE_URL do ambiente e respeitado."""
    monkeypatch.chdir(tmp_path)
    url = "postgresql://u:p@localhost:5432/d"
    monkeypatch.setenv("ANUBIS_DATABASE_URL", url)
    assert Settings().database_url == url
