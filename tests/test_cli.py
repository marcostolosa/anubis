"""Testes da CLI (`anubis ...`) via ``typer.testing.CliRunner``.

Os comandos sao finos: validam argumentos e delegam ao motor/relatorio. Aqui o
motor e as funcoes de I/O sao mockados; o foco e o fluxo da CLI (exit codes,
ramos de erro, despacho) sem rede nem Docker.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner

from anubis import __version__
from anubis.cli.main import app
from anubis.core.runner import EXIT_ERROR, EXIT_FINDINGS, EXIT_OK, EXIT_REFUSED, ScanResult
from anubis.graph.models import Finding, Severity

runner = CliRunner()


# -- --version / help -------------------------------------------------------
def test_version() -> None:
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert __version__ in result.stdout


# -- doctor -----------------------------------------------------------------
class _Check:
    def __init__(self, name: str, status: object, detail: str) -> None:
        self.name = name
        self.status = status
        self.detail = detail


def test_doctor_ready(monkeypatch: pytest.MonkeyPatch) -> None:
    import anubis.diagnostics as diag

    monkeypatch.setattr(diag, "run_doctor", lambda settings: [])
    monkeypatch.setattr(diag, "doctor_ready", lambda checks: True)
    result = runner.invoke(app, ["doctor"])
    assert result.exit_code == 0
    assert "preflight" in result.stdout.lower()


def test_doctor_nao_pronto_sai_2(monkeypatch: pytest.MonkeyPatch) -> None:
    import anubis.diagnostics as diag

    check = _Check("docker", diag.CheckStatus.FAIL, "ausente")
    monkeypatch.setattr(diag, "run_doctor", lambda settings: [check])
    monkeypatch.setattr(diag, "doctor_ready", lambda checks: False)
    result = runner.invoke(app, ["doctor"])
    assert result.exit_code == 2


# -- skills -----------------------------------------------------------------
def test_skills_lista(monkeypatch: pytest.MonkeyPatch) -> None:
    import anubis.skills.loader as loader

    class _Skill:
        name = "xss-hunter"
        description = "caca XSS"

    monkeypatch.setattr(loader, "list_skills", lambda: [_Skill()])
    result = runner.invoke(app, ["skills"])
    assert result.exit_code == 0
    assert "xss-hunter" in result.stdout


def test_skills_vazio(monkeypatch: pytest.MonkeyPatch) -> None:
    import anubis.skills.loader as loader

    monkeypatch.setattr(loader, "list_skills", lambda: [])
    result = runner.invoke(app, ["skills"])
    assert result.exit_code == 0
    assert "nenhuma skill" in result.stdout.lower()


# -- auth status / login ----------------------------------------------------
def test_auth_status(monkeypatch: pytest.MonkeyPatch) -> None:
    import anubis.llm.subscription as sub

    monkeypatch.setattr(
        sub,
        "auth_status",
        lambda provider: {"installed": True, "logged_in": provider == "claude", "plan": "pro"},
    )
    result = runner.invoke(app, ["auth", "status"])
    assert result.exit_code == 0
    assert "codex" in result.stdout and "claude" in result.stdout


def test_auth_login_sucesso(monkeypatch: pytest.MonkeyPatch) -> None:
    import anubis.llm.subscription as sub

    monkeypatch.setattr(sub, "login", lambda provider: 0)
    result = runner.invoke(app, ["auth", "login", "claude"])
    assert result.exit_code == 0
    assert "conectado" in result.stdout.lower()


def test_auth_login_erro_cli(monkeypatch: pytest.MonkeyPatch) -> None:
    import anubis.llm.subscription as sub

    def _boom(provider: str) -> int:
        raise sub.SubscriptionCLIError("codex nao instalado")

    monkeypatch.setattr(sub, "login", _boom)
    result = runner.invoke(app, ["auth", "login", "codex"])
    assert result.exit_code == 2


# -- scan (motor mockado) ---------------------------------------------------
def _patch_scan(monkeypatch: pytest.MonkeyPatch, result_obj: ScanResult, tmp_path: Path) -> None:
    import anubis.core.runner as rn
    import anubis.report.artifacts as art

    monkeypatch.setattr(rn, "execute_scan", lambda request, settings: result_obj)
    monkeypatch.setattr(art, "save_findings", lambda findings, runs_dir: tmp_path / "findings.json")


def test_scan_sem_findings(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    _patch_scan(monkeypatch, ScanResult(exit_code=EXIT_OK, findings=[], turns=3), tmp_path)
    result = runner.invoke(app, ["scan", "--target", "example.com"])
    assert result.exit_code == EXIT_OK
    assert "sem findings" in result.stdout.lower()


def test_scan_memoria_do_ultimo_teste_mostra_diff(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Reteste do MESMO alvo: carrega findings do run anterior e imprime o diff."""
    import anubis.config.settings as cfg
    from anubis.config.settings import Settings
    from anubis.graph.store import GraphStore

    runs = tmp_path / "runs"
    prior = GraphStore.create(runs, "run-old", goal="example.com", target="example.com")
    prior.add_finding(Finding(id="1", title="SQLi", severity=Severity.HIGH))
    prior.add_finding(Finding(id="2", title="XSS", severity=Severity.MEDIUM))
    prior.save()
    monkeypatch.setattr(cfg, "load_settings", lambda: Settings(runs_dir=runs))

    cur = [
        Finding(id="3", title="XSS", severity=Severity.MEDIUM),
        Finding(id="4", title="SSRF", severity=Severity.HIGH),
    ]
    _patch_scan(monkeypatch, ScanResult(exit_code=EXIT_FINDINGS, findings=cur, turns=2), tmp_path)
    result = runner.invoke(app, ["scan", "--target", "example.com"])
    assert result.exit_code == EXIT_FINDINGS
    out = result.stdout
    assert "memoria" in out.lower()  # carregou o teste anterior
    assert "corrigido" in out  # bloco de diff (SQLi sumiu)
    assert "SSRF" in out  # finding novo


def test_scan_com_findings_exit_nao_zero(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    f = Finding(id="F-1", title="RCE", severity=Severity.CRITICAL)
    _patch_scan(monkeypatch, ScanResult(exit_code=EXIT_FINDINGS, findings=[f], turns=7), tmp_path)
    result = runner.invoke(app, ["scan", "--target", "example.com", "-n"])
    assert result.exit_code == EXIT_FINDINGS
    assert "RCE" in result.stdout


def test_scan_recusado(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    import anubis.core.runner as rn

    monkeypatch.setattr(
        rn,
        "execute_scan",
        lambda request, settings: ScanResult(
            exit_code=EXIT_REFUSED, findings=[], refused_reason="alvo fora de escopo"
        ),
    )
    result = runner.invoke(app, ["scan", "--target", "nao-autorizado.test"])
    assert result.exit_code == EXIT_REFUSED
    assert "recusado" in result.stdout.lower()


def test_scan_erro_motor(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    import anubis.core.runner as rn

    monkeypatch.setattr(
        rn,
        "execute_scan",
        lambda request, settings: ScanResult(
            exit_code=EXIT_ERROR, findings=[], refused_reason="motor caiu"
        ),
    )
    result = runner.invoke(app, ["scan", "--target", "example.com"])
    assert result.exit_code == EXIT_ERROR


# -- report -----------------------------------------------------------------
def test_report_formato_invalido() -> None:
    # a mensagem vai para o error_console (stderr); aqui basta o exit code
    result = runner.invoke(app, ["report", "--run", ".", "--format", "docx"])
    assert result.exit_code == 2


def test_report_pdf_sem_out() -> None:
    result = runner.invoke(app, ["report", "--run", ".", "--format", "pdf"])
    assert result.exit_code == 2
    assert "pdf" in result.stdout.lower()


def test_report_md_stdout(monkeypatch: pytest.MonkeyPatch) -> None:
    import anubis.cli.main as cli
    import anubis.report.engine as engine

    monkeypatch.setattr(cli, "_read_report_findings", lambda run: [])
    monkeypatch.setattr(engine, "export", lambda findings, fmt: b"# Relatorio")
    result = runner.invoke(app, ["report", "--run", ".", "--format", "md"])
    assert result.exit_code == 0
    assert "Relatorio" in result.stdout


# -- view -------------------------------------------------------------------
def test_view_sem_findings(monkeypatch: pytest.MonkeyPatch) -> None:
    import anubis.cli.main as cli

    monkeypatch.setattr(cli, "_read_report_findings", lambda run: [])
    result = runner.invoke(app, ["view", "."])
    assert result.exit_code == 0
    assert "nenhum finding" in result.stdout.lower()


def test_view_com_findings(monkeypatch: pytest.MonkeyPatch) -> None:
    import anubis.cli.main as cli

    f = Finding(id="F-1", title="SSRF", severity=Severity.HIGH)
    monkeypatch.setattr(cli, "_read_report_findings", lambda run: [f])
    result = runner.invoke(app, ["view", "."])
    assert result.exit_code == 0
    assert "SSRF" in result.stdout


# -- ingest -----------------------------------------------------------------
def test_ingest_scanner_invalido() -> None:
    result = runner.invoke(app, ["ingest", "--scanner", "xpto", "--file", ".", "--run", "."])
    assert result.exit_code == 2
    assert "inv" in result.stdout.lower()


def test_ingest_arquivo_inexistente(tmp_path: Path) -> None:
    missing = tmp_path / "nope.json"
    result = runner.invoke(
        app,
        ["ingest", "--scanner", "nuclei", "--file", str(missing), "--run", str(tmp_path)],
    )
    assert result.exit_code == 2
    assert "encontrado" in result.stdout.lower()


# -- up (sem docker-compose.yml) --------------------------------------------
def test_up_sem_compose(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.chdir(tmp_path)  # sem docker-compose.yml aqui
    result = runner.invoke(app, ["up"])
    assert result.exit_code == 2  # erro vai para stderr (error_console)
