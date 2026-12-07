"""Memoria de runs anteriores (``anubis.report.history``)."""

from __future__ import annotations

import os
from pathlib import Path

from anubis.graph.models import Finding, Severity
from anubis.graph.store import GraphStore
from anubis.report.history import (
    findings_of,
    last_run_graph_for_target,
    render_prior_context,
)


def _make_run(runs_dir: Path, run_id: str, target: str, titles: list[str], mtime: float) -> None:
    store = GraphStore.create(runs_dir, run_id, goal=target, target=target)
    for i, t in enumerate(titles):
        store.add_finding(Finding(id=f"{run_id}-{i}", title=t, severity=Severity.HIGH))
    path = store.save()
    os.utime(path, (mtime, mtime))  # mtime deterministico para ordenar


def test_acha_o_run_mais_recente_do_alvo(tmp_path: Path) -> None:
    runs = tmp_path / "runs"
    _make_run(runs, "run-antigo", "10.10.10.5", ["SQLi"], mtime=1000)
    _make_run(runs, "run-novo", "10.10.10.5", ["XSS", "SSRF"], mtime=2000)
    _make_run(runs, "run-outro-alvo", "10.10.10.9", ["IDOR"], mtime=3000)

    graph = last_run_graph_for_target(runs, "10.10.10.5")
    assert graph is not None
    assert graph.run_id == "run-novo"
    assert {f.title for f in findings_of(graph)} == {"XSS", "SSRF"}


def test_exclui_run_atual(tmp_path: Path) -> None:
    runs = tmp_path / "runs"
    _make_run(runs, "run-1", "alvo.htb", ["A"], mtime=1000)
    _make_run(runs, "run-2", "alvo.htb", ["B"], mtime=2000)
    # excluindo o mais novo, sobra o anterior
    graph = last_run_graph_for_target(runs, "alvo.htb", exclude_run_id="run-2")
    assert graph is not None and graph.run_id == "run-1"


def test_none_quando_alvo_nunca_testado(tmp_path: Path) -> None:
    runs = tmp_path / "runs"
    _make_run(runs, "run-1", "10.0.0.1", ["A"], mtime=1000)
    assert last_run_graph_for_target(runs, "nunca-visto.htb") is None


def test_none_quando_runs_dir_inexistente(tmp_path: Path) -> None:
    assert last_run_graph_for_target(tmp_path / "nao-existe", "x") is None


def test_render_prior_context() -> None:
    findings = [Finding(id="1", title="SQLi", severity=Severity.CRITICAL)]
    txt = render_prior_context(findings, when="2026-12-01")
    assert "Teste anterior (2026-12-01)" in txt
    assert "SQLi" in txt
    assert "critical" in txt
    # sem findings: mensagem clara
    assert "nenhum finding" in render_prior_context([], when="2026-12-01")
