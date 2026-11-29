"""Preflight operacional e contrato do comando `anubis doctor`."""

from __future__ import annotations

from typer.testing import CliRunner

from anubis.cli.main import app
from anubis.config.settings import LLMSettings, Settings
from anubis.diagnostics import (
    CheckStatus,
    DoctorCheck,
    _llm_check,
    doctor_ready,
)


def test_doctor_ready_ignora_falha_opcional() -> None:
    checks = [
        DoctorCheck("core", CheckStatus.OK, "ok"),
        DoctorCheck("optional", CheckStatus.FAIL, "ausente", required=False),
    ]
    assert doctor_ready(checks)
    assert not doctor_ready([DoctorCheck("core", CheckStatus.FAIL, "quebrado")])


def test_llm_api_sem_credencial_falha_fechado(monkeypatch) -> None:
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    settings = Settings(llm=LLMSettings(backend="api", model="anthropic/claude-sonnet"))

    check = _llm_check(settings)

    assert check.status is CheckStatus.FAIL
    assert "credencial ausente" in check.detail


def test_llm_local_com_api_base_passa(monkeypatch) -> None:
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    settings = Settings(
        llm=LLMSettings(
            backend="api",
            model="openai/local-model",
            api_base="http://127.0.0.1:11434",
        )
    )

    assert _llm_check(settings).status is CheckStatus.OK


def test_cli_doctor_retorna_dois_quando_check_obrigatorio_falha(monkeypatch) -> None:
    from anubis import diagnostics

    monkeypatch.setattr(
        diagnostics,
        "run_doctor",
        lambda settings: [DoctorCheck("docker", CheckStatus.FAIL, "daemon indisponível")],
    )

    result = CliRunner().invoke(app, ["doctor"])

    assert result.exit_code == 2
    assert "daemon indisponível" in result.stdout


def test_cli_doctor_sucesso(monkeypatch) -> None:
    from anubis import diagnostics

    monkeypatch.setattr(
        diagnostics,
        "run_doctor",
        lambda settings: [DoctorCheck("docker", CheckStatus.OK, "ok")],
    )

    result = CliRunner().invoke(app, ["doctor"])

    assert result.exit_code == 0
    assert "ok" in result.stdout
