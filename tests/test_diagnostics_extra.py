"""Cobertura adicional dos helpers do preflight (``anubis.diagnostics``).

Foca os ramos puros que ``test_doctor`` nao cobre: backend de assinatura
(codex/claude), provider de API sem chave conhecida (WARN), checagem do proxy,
diretorio de runs e o resumo seguro de erro. O Docker e exercitado de forma
indireta por ``run_doctor`` (daemon ausente vira FAIL, sem efeito colateral).
"""

from __future__ import annotations

from pathlib import Path

import pytest

import anubis.diagnostics as diag
from anubis.config.settings import Settings
from anubis.diagnostics import (
    CheckStatus,
    _llm_check,
    _proxy_check,
    _runs_dir_check,
    _safe_error,
    run_doctor,
)


def _settings(tmp_path: Path, **llm: object) -> Settings:
    base = Settings(runs_dir=tmp_path / "runs")
    if llm:
        return base.model_copy(update={"llm": base.llm.model_copy(update=llm)})
    return base


# -- runs_dir ---------------------------------------------------------------
def test_runs_dir_gravavel(tmp_path: Path) -> None:
    (tmp_path / "runs").mkdir()
    check = _runs_dir_check(tmp_path / "runs")
    assert check.status is CheckStatus.OK


def test_runs_dir_inexistente_mas_pai_gravavel(tmp_path: Path) -> None:
    # runs_dir nao existe: cai para o diretorio pai (que existe e e gravavel)
    check = _runs_dir_check(tmp_path / "ainda-nao")
    assert check.status is CheckStatus.OK


# -- llm (assinatura) -------------------------------------------------------
def test_llm_codex_autenticado(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(
        diag, "auth_status", lambda p: {"installed": True, "logged_in": True, "plan": "Plus"}
    )
    check = _llm_check(_settings(tmp_path, backend="codex"))
    assert check.status is CheckStatus.OK
    assert "Plus" in check.detail


def test_llm_claude_sem_login(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(
        diag, "auth_status", lambda p: {"installed": True, "logged_in": False}
    )
    check = _llm_check(_settings(tmp_path, backend="claude"))
    assert check.status is CheckStatus.FAIL


# -- llm (api) --------------------------------------------------------------
def test_llm_provider_desconhecido_warn(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.delenv("MISTRAL_API_KEY", raising=False)
    s = _settings(tmp_path, backend="api", model="mistral/large", api_base=None)
    check = _llm_check(s)
    assert check.status is CheckStatus.WARN
    assert "mistral" in check.detail


def test_llm_provider_com_chave_ok(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "sk-teste")
    s = _settings(tmp_path, backend="api", model="openai/gpt-4o", api_base=None)
    assert _llm_check(s).status is CheckStatus.OK


# -- proxy ------------------------------------------------------------------
def test_proxy_presente(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(diag.shutil, "which", lambda name: "/usr/bin/mitmdump")
    check = _proxy_check(_settings(tmp_path))
    assert check.status is CheckStatus.OK


def test_proxy_ausente_sem_exigir(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(diag.shutil, "which", lambda name: None)
    s = _settings(tmp_path).model_copy(update={"enable_proxy": False})
    check = _proxy_check(s)
    assert check.status is CheckStatus.WARN
    assert check.required is False


# -- helpers / run_doctor ---------------------------------------------------
def test_safe_error_curto_e_sem_objeto() -> None:
    msg = _safe_error(ValueError("x" * 500))
    assert msg.startswith("ValueError: ")
    assert len(msg) <= len("ValueError: ") + 240


def test_run_doctor_monta_a_lista(tmp_path: Path) -> None:
    checks = run_doctor(_settings(tmp_path))
    names = {c.name for c in checks}
    assert {"python", "runs_dir", "llm", "docker", "mitmproxy"} <= names
