"""Smoke tests do runner single-agent (fase 1) com sandbox/LLM mockados."""

from __future__ import annotations

import json
from types import SimpleNamespace

import litellm
import pytest
from typer.testing import CliRunner

from anubis.config.settings import Settings
from anubis.core import runner
from anubis.core.runner import (
    EXIT_ERROR,
    EXIT_FINDINGS,
    EXIT_OK,
    EXIT_REFUSED,
    ScanRequest,
    execute_scan,
)
from anubis.sandbox.docker import ExecResult


class _FakeSandbox:
    def __init__(self, settings) -> None:
        self.started = False
        self.stopped = False
        self.commands: list[str] = []
        self.evidence_proxy = False

    def start(self) -> str:
        self.started = True
        return "fake-container"

    def recent_flows(self, limit: int = 30) -> list:
        return []

    def copy_proxy_out(self, dest) -> None:
        pass

    def copy_tree_in(self, src_dir, dst: str = "/work/src") -> None:
        self.copied_tree = (str(src_dir), dst)

    def exec(self, command: str, timeout: int = 120) -> ExecResult:
        self.commands.append(command)
        return ExecResult(exit_code=0, stdout=f"saída de: {command}", stderr="")

    def stop(self) -> None:
        self.stopped = True


class _FakeRecorder:
    def __init__(self, *_a, **_k) -> None:
        self.port: int | None = None

    def start(self, port: int = 8788) -> None:  # noqa: D401
        self.port = port

    def ca_cert_path(self):
        from pathlib import Path

        return Path("nao-existe-mitm-ca.pem")

    def recent_flows(self, limit: int = 30) -> list:
        return []

    def bind(self, finding_id: str, evidence_id: str) -> None:
        pass

    def stop(self) -> None:
        pass


def _message(content=None, tool_calls=None):
    message = SimpleNamespace(content=content, tool_calls=tool_calls or [])
    return SimpleNamespace(
        choices=[SimpleNamespace(message=message)],
        usage=SimpleNamespace(prompt_tokens=5, completion_tokens=5),
    )


def _tc(call_id: str, name: str, args: dict):
    return SimpleNamespace(
        id=call_id, function=SimpleNamespace(name=name, arguments=json.dumps(args))
    )


@pytest.fixture
def _patch_io(monkeypatch: pytest.MonkeyPatch) -> _FakeSandbox:
    sandbox_holder: dict[str, _FakeSandbox] = {}

    def make_sandbox(settings):
        sb = _FakeSandbox(settings)
        sandbox_holder["sb"] = sb
        return sb

    monkeypatch.setattr(runner, "Sandbox", make_sandbox)
    monkeypatch.setattr(runner, "Recorder", _FakeRecorder)
    return sandbox_holder  # type: ignore[return-value]


def test_scan_roda_loop_shell_e_finish_com_finding(
    monkeypatch: pytest.MonkeyPatch, _patch_io
) -> None:
    # 1ª volta: chama shell; 2ª volta: finish com um finding provado.
    responses = iter(
        [
            _message(tool_calls=[_tc("c1", "shell", {"command": "nmap -sV alvo"})]),
            _message(
                tool_calls=[
                    _tc(
                        "c2",
                        "finish",
                        {
                            "summary": "porta 80 aberta com app vulnerável",
                            "findings": [
                                {"title": "XSS refletido", "severity": "high", "owasp": "A03:2021"}
                            ],
                        },
                    )
                ]
            ),
        ]
    )
    monkeypatch.setattr(litellm, "completion", lambda model, messages, **k: next(responses))

    settings = Settings(require_authorization=False)
    # quick e o unico modo single-agent (Graph of Agents e padrao em balanced/deep).
    result = execute_scan(
        ScanRequest(target="http://scanme.local", non_interactive=True, scan_mode="quick"),
        settings=settings,
    )

    assert result.turns == 2
    assert len(result.findings) == 1
    assert result.findings[0].title == "XSS refletido"
    assert result.exit_code == EXIT_FINDINGS  # modo -n com findings ⇒ exit!=0
    # o shell embrulha o comando no workdir persistente do agente (cd antes de rodar),
    # entao o comando real do modelo deve chegar intacto no fim do que foi executado
    assert len(_patch_io["sb"].commands) == 1
    assert _patch_io["sb"].commands[0].endswith("nmap -sV alvo")
    assert "/root/anubis/orchestrator" in _patch_io["sb"].commands[0]
    assert _patch_io["sb"].started and _patch_io["sb"].stopped


def test_scan_whitebox_copia_codigo_fonte(
    monkeypatch: pytest.MonkeyPatch, _patch_io, tmp_path
) -> None:
    # source_dir setado ⇒ o runner copia a arvore para /work/src (teste whitebox).
    src = tmp_path / "app"
    src.mkdir()
    (src / "main.py").write_text("x=1\n", encoding="utf-8")
    responses = iter(
        [_message(content="sem achados", tool_calls=[_tc("c1", "finish", {"summary": "ok"})])]
    )
    monkeypatch.setattr(litellm, "completion", lambda model, messages, **k: next(responses))

    settings = Settings(require_authorization=False)
    execute_scan(
        ScanRequest(target="http://x.local", non_interactive=True, source_dir=src),
        settings=settings,
    )

    assert _patch_io["sb"].copied_tree == (str(src), "/work/src")


def test_scan_sem_findings_exit_zero(monkeypatch: pytest.MonkeyPatch, _patch_io) -> None:
    def fake(model, messages, **k):
        return _message(tool_calls=[_tc("c1", "finish", {"summary": "nada"})])

    monkeypatch.setattr(litellm, "completion", fake)
    settings = Settings(require_authorization=False)
    result = execute_scan(
        ScanRequest(target="http://x.local", non_interactive=True), settings=settings
    )

    assert result.findings == []
    assert result.exit_code == EXIT_OK


def test_scan_erro_inesperado_vira_exit_error(
    monkeypatch: pytest.MonkeyPatch, _patch_io
) -> None:
    def fake(model, messages, **k):
        raise TypeError("kwarg inválido")  # erro não-recuperável do gateway

    monkeypatch.setattr(litellm, "completion", fake)
    settings = Settings(require_authorization=False)
    result = execute_scan(ScanRequest(target="http://x.local"), settings=settings)

    assert result.exit_code == EXIT_ERROR
    assert result.refused_reason
    assert _patch_io["sb"].stopped  # teardown aconteceu mesmo com erro


def test_scan_recusa_sem_autorizacao(_patch_io) -> None:
    settings = Settings(require_authorization=True)
    result = execute_scan(ScanRequest(target="http://x.local"), settings=settings)
    assert result.exit_code == EXIT_REFUSED
    assert result.refused_reason


def test_scan_recusa_roe_expirada(tmp_path, _patch_io) -> None:
    scope = tmp_path / "scope.yaml"
    scope.write_text(
        """\
client: ACME
authorized_by: ciso@acme.test
window: 2020-01-01..2020-01-02
in_scope:
  - x.local
""",
        encoding="utf-8",
    )

    result = execute_scan(
        ScanRequest(target="x.local", scope_file=scope),
        settings=Settings(require_authorization=True),
    )

    assert result.exit_code == EXIT_REFUSED
    assert result.refused_reason and "janela" in result.refused_reason
    assert _patch_io == {}


def test_cli_scan_invoca_runner(monkeypatch: pytest.MonkeyPatch) -> None:
    from anubis.cli import main as cli_main

    captured: dict[str, object] = {}

    def fake_execute(request, settings=None):
        captured["target"] = request.target
        captured["backend"] = settings.llm.backend
        return runner.ScanResult(exit_code=EXIT_OK, turns=1)

    monkeypatch.setattr(runner, "execute_scan", fake_execute)

    out = CliRunner().invoke(
        cli_main.app,
        ["scan", "--target", "http://cli.local", "--llm", "codex"],
    )

    assert captured["target"] == "http://cli.local"
    assert captured["backend"] == "codex"
    assert out.exit_code == EXIT_OK
