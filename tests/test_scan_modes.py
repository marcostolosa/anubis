"""Testes dos modos de scan (quick/balanced/deep) e do recorte por diff (CI)."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from anubis.config.settings import Settings, apply_scan_mode
from anubis.core import runner
from anubis.core.runner import ScanRequest


def test_apply_scan_mode_quick_reduz_budgets() -> None:
    base = Settings()
    quick = apply_scan_mode(base, "quick")
    assert quick.llm.turn_budget == 40
    assert quick.guard.command_budget == 25
    assert quick.multi_agent is False


def test_apply_scan_mode_deep_liga_multi_agente() -> None:
    deep = apply_scan_mode(Settings(), "deep")
    assert deep.multi_agent is True
    assert deep.llm.turn_budget == 300


def test_apply_scan_mode_balanced_liga_multi_agente() -> None:
    # Graph of Agents virou a orquestracao padrao: balanced ja sobe o time.
    balanced = apply_scan_mode(Settings(), "balanced")
    assert balanced.llm.turn_budget == 200
    assert balanced.multi_agent is True


def test_apply_scan_mode_respeita_multi_ja_ligado() -> None:
    # --multi/env ligam multi_agent; um modo nao-deep nao deve desligar.
    base = Settings(multi_agent=True)
    quick = apply_scan_mode(base, "quick")
    assert quick.multi_agent is True


def test_apply_scan_mode_desconhecido_nao_altera() -> None:
    base = Settings()
    same = apply_scan_mode(base, "inexistente")
    assert same.llm.turn_budget == base.llm.turn_budget


def test_mode_directive_por_modo() -> None:
    assert "quick" in runner._mode_directive("quick").lower()
    assert "deep" in runner._mode_directive("deep").lower()
    assert "balanced" in runner._mode_directive("balanced").lower()


def test_diff_directive_lista_arquivos() -> None:
    out = runner._diff_directive(["a/x.py", "b/y.py"])
    assert "a/x.py" in out and "b/y.py" in out
    assert runner._diff_directive(None) == ""
    assert runner._diff_directive([]) == ""


def test_goal_inclui_arquivos_do_diff() -> None:
    req = ScanRequest(target="http://alvo.local", scan_mode="quick", changed_files=["app/login.py"])
    goal = runner._initial_goal(req)
    assert "app/login.py" in goal
    assert "quick" in goal.lower()
    planner = runner._planner_goal(req)
    assert "app/login.py" in planner


def _git(args: list[str], cwd: Path) -> None:
    subprocess.run(  # noqa: S603 - git fixo em repo temporario de teste
        ["git", *args],  # noqa: S607
        cwd=str(cwd),
        check=True,
        capture_output=True,
        text=True,
    )


def test_git_changed_files(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(["init", "-q"], repo)
    _git(["config", "user.email", "t@example.com"], repo)
    _git(["config", "user.name", "Test"], repo)
    (repo / "a.txt").write_text("um", encoding="utf-8")
    _git(["add", "-A"], repo)
    _git(["commit", "-qm", "base"], repo)
    (repo / "b.txt").write_text("dois", encoding="utf-8")
    _git(["add", "-A"], repo)
    _git(["commit", "-qm", "muda"], repo)

    changed = runner.git_changed_files("HEAD~1", repo=repo)
    assert "b.txt" in changed


def test_git_changed_files_falha_fechado_fora_de_repo(tmp_path: Path) -> None:
    with pytest.raises(RuntimeError, match="git diff falhou"):
        runner.git_changed_files("HEAD~1", repo=tmp_path)


def test_git_changed_files_recusa_ref_opcao() -> None:
    with pytest.raises(ValueError, match="referência git inválida"):
        runner.git_changed_files("--output=/tmp/nao")
