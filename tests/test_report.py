"""Testes da Fase 5: scoring CVSS, motor de export e o comando CLI `report`."""

from __future__ import annotations

import io
import json
from pathlib import Path

import pytest
from rich.console import Console
from typer.testing import CliRunner

from anubis.cli import main as cli_main
from anubis.graph.models import Finding, IntentStatus, Severity, VerificationStatus
from anubis.graph.store import GraphStore
from anubis.interface.viewer import live as live_viewer
from anubis.report.artifacts import attach_evidence, load_findings, save_findings
from anubis.report.engine import EXPORT_FORMATS, export, sort_findings, summarize
from anubis.report.pdf import text_pdf
from anubis.report.scoring import score_from_vector, severity_from_score, severity_rank


def _findings() -> list[Finding]:
    return [
        Finding(id="F-1", title="XSS refletido", severity=Severity.MEDIUM, owasp="A03:2021"),
        Finding(
            id="F-2",
            title="SQLi",
            severity=Severity.CRITICAL,
            cvss=9.8,
            description="injeção em /login",
            poc="' OR 1=1 --",
            status=VerificationStatus.VERIFIED,
        ),
        Finding(id="F-3", title="Banner info", severity=Severity.INFO),
    ]


# --------------------------------------------------------------------------- #
# scoring
# --------------------------------------------------------------------------- #


def test_severity_from_score_faixas() -> None:
    assert severity_from_score(0.0) is Severity.INFO
    assert severity_from_score(2.0) is Severity.LOW
    assert severity_from_score(5.5) is Severity.MEDIUM
    assert severity_from_score(7.0) is Severity.HIGH
    assert severity_from_score(9.8) is Severity.CRITICAL


def test_score_from_vector_valido() -> None:
    score = score_from_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    assert score == 9.8


def test_score_from_vector_invalido() -> None:
    assert score_from_vector("lixo") is None
    assert score_from_vector("") is None


def test_severity_rank_ordena() -> None:
    assert severity_rank(Severity.CRITICAL) > severity_rank(Severity.INFO)


# --------------------------------------------------------------------------- #
# engine
# --------------------------------------------------------------------------- #


def test_sort_e_summarize() -> None:
    ordered = sort_findings(_findings())
    assert ordered[0].severity is Severity.CRITICAL  # mais grave primeiro
    counts = summarize(_findings())
    assert counts["critical"] == 1
    assert counts["medium"] == 1
    assert counts["info"] == 1


def test_export_formato_invalido() -> None:
    with pytest.raises(ValueError, match="formato invalido"):
        export([], "docx")


def test_export_json() -> None:
    data = json.loads(export(_findings(), "json"))
    assert data["tool"] == "ANUBIS"
    assert data["summary"]["critical"] == 1
    assert data["findings"][0]["severity"] == "critical"  # ordenado


def test_export_csv() -> None:
    text = export(_findings(), "csv").decode("utf-8")
    assert text.splitlines()[0].startswith("id,title,severity")
    assert "SQLi" in text


def test_export_sarif() -> None:
    doc = json.loads(export(_findings(), "sarif"))
    assert doc["version"] == "2.1.0"
    run = doc["runs"][0]
    assert run["tool"]["driver"]["name"] == "ANUBIS"
    first = run["results"][0]
    assert first["level"] == "error"  # critical -> error
    assert first["ruleId"]  # owasp ou id


def test_export_md() -> None:
    text = export(_findings(), "md").decode("utf-8")
    assert text.startswith("# ANUBIS")
    assert "## Findings" in text
    assert "SQLi" in text


def test_export_md_vazio() -> None:
    text = export([], "md").decode("utf-8")
    assert "Nenhum finding provado." in text


def test_export_pdf_valido() -> None:
    data = export(_findings(), "pdf")
    assert data.startswith(b"%PDF-1.4")
    assert data.rstrip().endswith(b"%%EOF")
    assert b"/Type /Catalog" in data
    assert b"startxref" in data


def test_pdf_multipagina() -> None:
    data = text_pdf([f"linha {i}" for i in range(200)])
    assert data.count(b"/Type /Page ") >= 3  # paginou


def test_todos_formatos_geram_bytes() -> None:
    for fmt in EXPORT_FORMATS:
        assert isinstance(export(_findings(), fmt), bytes)


# --------------------------------------------------------------------------- #
# CLI report
# --------------------------------------------------------------------------- #


def _make_run(tmp_path: Path) -> Path:
    store = GraphStore.create(tmp_path, "run-test", goal="g", target="http://alvo.test")
    for finding in _findings():
        store.add_finding(finding)
    store.save()
    return tmp_path / "run-test"


def test_cli_report_json(tmp_path: Path) -> None:
    run_dir = _make_run(tmp_path)
    out = CliRunner().invoke(cli_main.app, ["report", "--run", str(run_dir), "--format", "json"])
    assert out.exit_code == 0
    assert "ANUBIS" in out.stdout


def test_cli_report_pdf_para_arquivo(tmp_path: Path) -> None:
    run_dir = _make_run(tmp_path)
    dest = tmp_path / "rel.pdf"
    out = CliRunner().invoke(
        cli_main.app,
        ["report", "--run", str(run_dir), "--format", "pdf", "--out", str(dest)],
    )
    assert out.exit_code == 0
    assert dest.read_bytes().startswith(b"%PDF-1.4")


def test_cli_report_run_inexistente(tmp_path: Path) -> None:
    out = CliRunner().invoke(
        cli_main.app, ["report", "--run", str(tmp_path / "nada"), "--format", "md"]
    )
    assert out.exit_code == 2


def test_cli_report_formato_invalido(tmp_path: Path) -> None:
    run_dir = _make_run(tmp_path)
    out = CliRunner().invoke(
        cli_main.app, ["report", "--run", str(run_dir), "--format", "docx"]
    )
    assert out.exit_code == 2


def test_evidence_round_trip_and_html_escaping(tmp_path: Path) -> None:
    evidence = tmp_path / "review.txt"
    evidence.write_bytes(b"reviewed file")
    findings = [Finding(id="F-1", title="<script>example</script>", severity=Severity.LOW)]
    attach_evidence(findings, "F-1", evidence)
    attach_evidence(findings, "F-1", evidence)
    report = save_findings(findings, tmp_path)
    saved = load_findings(report.parent)
    assert len(saved[0].evidence_artifacts) == 1
    assert saved[0].evidence_artifacts[0].size_bytes == 13
    assert saved[0].status is VerificationStatus.UNVERIFIED

    html = tmp_path / "report.html"
    args = ["view", str(report), "--html", str(html)]
    result = CliRunner().invoke(cli_main.app, args)
    assert result.exit_code == 0, result.output
    page = html.read_text(encoding="utf-8")
    assert "&lt;script&gt;example&lt;/script&gt;" in page
    assert "<script>" not in page
    assert saved[0].evidence_artifacts[0].sha256 in page
    assert CliRunner().invoke(cli_main.app, args).exit_code == 2


def test_cli_manual_review_preserves_original(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ANUBIS_RUNS_DIR", str(tmp_path / "reviews"))
    finding = Finding(id="F-1", title="Configuração", severity=Severity.LOW)
    original = save_findings([finding], tmp_path)
    args = ["review", "--run", str(original), "--finding", "F-1", "--verdict", "fixed"]
    cli = CliRunner()
    assert cli.invoke(cli_main.app, [*args, "--note", "  "]).exit_code == 2
    result = cli.invoke(cli_main.app, [*args, "--note", "Configuração revisada"])
    assert result.exit_code == 0, result.output
    (updated,) = (tmp_path / "reviews").glob("reports/*/findings.json")
    reviewed = load_findings(updated)[0]
    assert reviewed.reviews[0].verdict.value == "fixed"
    assert reviewed.status == finding.status
    assert load_findings(original)[0].reviews == []
    assert b"Configura\xc3\xa7\xc3\xa3o revisada" in export([reviewed], "html")


def test_live_view_reads_saved_agent_snapshot(tmp_path: Path) -> None:
    store = GraphStore.create(tmp_path, "viewer-demo")
    intent = store.add_intent(role="reviewer", objective="Revisar configuração")
    store.update_intent(intent.id, status=IntentStatus.IN_PROGRESS, agent="review-worker")
    graph = store.save()

    result = CliRunner().invoke(
        cli_main.app, ["view", str(graph.parent), "--live"], env={"COLUMNS": "120"}
    )
    assert result.exit_code == 0, result.output
    assert "review-worker" in result.output
    assert "in_progress" in result.output


def test_live_view_refreshes_after_snapshot_changes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = GraphStore.create(tmp_path, "viewer-demo")
    intent = store.add_intent(role="reviewer", objective="Revisar configuração")
    store.save()
    output = io.StringIO()
    console = Console(file=output, force_terminal=True, width=120)
    cycles = 0

    def next_snapshot(_seconds: float) -> None:
        nonlocal cycles
        if cycles:
            raise KeyboardInterrupt
        cycles += 1
        store.update_intent(intent.id, status=IntentStatus.DONE, agent="review-worker")
        store.save()

    monkeypatch.setattr(live_viewer, "sleep", next_snapshot)
    with pytest.raises(KeyboardInterrupt):
        live_viewer.follow_run(store.path, console)
    rendered = output.getvalue()
    assert "pending" in rendered
    assert "done" in rendered
    assert "review-worker" in rendered
