"""Smoke test do runner multi-agente (Graph of Agents) com LLM/sandbox mockados."""

from __future__ import annotations

import json
import threading
from pathlib import Path
from types import SimpleNamespace

import litellm
import pytest

from anubis.config.settings import Settings
from anubis.core import runner
from anubis.core.runner import EXIT_FINDINGS, ScanRequest, execute_scan
from anubis.graph.store import GraphStore
from anubis.sandbox.docker import ExecResult


class _FakeSandbox:
    def __init__(self, settings) -> None:
        self.started = False
        self.stopped = False
        self.commands: list[str] = []
        self._lock = threading.Lock()
        self.evidence_proxy = False

    def start(self) -> str:
        self.started = True
        return "fake-container"

    def recent_flows(self, limit: int = 30) -> list:
        return []

    def copy_proxy_out(self, dest) -> None:
        pass

    def exec(self, command: str, timeout: int = 120) -> ExecResult:
        with self._lock:
            self.commands.append(command)
        return ExecResult(exit_code=0, stdout=f"saída de: {command}", stderr="")

    def stop(self) -> None:
        self.stopped = True


class _FakeRecorder:
    def __init__(self, *_a, **_k) -> None:
        self.port: int | None = None

    def start(self, port: int = 8788) -> None:
        self.port = port

    def ca_cert_path(self) -> Path:
        return Path("nao-existe-mitm-ca.pem")

    def recent_flows(self, limit: int = 30) -> list:
        return []

    def bind(self, finding_id: str, evidence_id: str) -> None:
        pass

    def stop(self) -> None:
        pass


def _message(tool_calls=None):
    message = SimpleNamespace(content=None, tool_calls=tool_calls or [])
    return SimpleNamespace(
        choices=[SimpleNamespace(message=message)],
        usage=SimpleNamespace(prompt_tokens=5, completion_tokens=5),
    )


def _tc(call_id: str, name: str, args: dict):
    return SimpleNamespace(
        id=call_id, function=SimpleNamespace(name=name, arguments=json.dumps(args))
    )


class _ScriptedLLM:
    """completion() thread-safe que responde por papel (detectado no system prompt)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._idx: dict[str, int] = {}
        self._by_role: dict[str, list] = {
            "orchestrator": [
                _message([_tc("o1", "agents_graph", {
                    "operation": "create_agent", "role": "recon", "task": "enumerar alvo",
                })]),
                _message([_tc("o2", "agents_graph", {"operation": "wait_for_agents"})]),
                _message([_tc("o3", "finish", {"summary": "varredura concluída"})]),
            ],
            "recon": [
                _message([_tc("r1", "shell", {"command": "nmap -sV alvo"})]),
                _message([_tc("r2", "graph_tools", {
                    "operation": "add_asset", "kind": "service", "value": "alvo:80",
                })]),
                _message([_tc("r3", "agent_finish", {
                    "summary": "80/tcp aberto",
                    "outcome": "success",
                    "findings": [{"title": "HTTP exposto", "severity": "medium",
                                  "owasp": "A05:2021"}],
                })]),
            ],
        }

    def _role(self, messages) -> str:
        system = str(messages[0].get("content", ""))
        return "recon" if "agente recon" in system else "orchestrator"

    def completion(self, model, messages, **kwargs):
        role = self._role(messages)
        with self._lock:
            i = self._idx.get(role, 0)
            self._idx[role] = i + 1
        seq = self._by_role[role]
        return seq[min(i, len(seq) - 1)]


@pytest.fixture
def _patch_io(monkeypatch: pytest.MonkeyPatch):
    holder: dict[str, _FakeSandbox] = {}

    def make_sandbox(settings):
        sb = _FakeSandbox(settings)
        holder["sb"] = sb
        return sb

    monkeypatch.setattr(runner, "Sandbox", make_sandbox)
    monkeypatch.setattr(runner, "Recorder", _FakeRecorder)
    monkeypatch.setattr(litellm, "completion", _ScriptedLLM().completion)
    return holder


def test_scan_multi_agente_despacha_recon_e_consolida(
    tmp_path: Path, _patch_io
) -> None:
    settings = Settings(require_authorization=False, multi_agent=True, runs_dir=tmp_path)
    result = execute_scan(
        ScanRequest(target="http://alvo.local", non_interactive=True), settings=settings
    )

    # o planner despachou o recon, que rodou shell e provou um finding; o shell
    # embrulha o comando no workdir persistente do worker, entao o comando real
    # do modelo deve chegar intacto no fim do que foi executado
    assert len(_patch_io["sb"].commands) == 1
    assert _patch_io["sb"].commands[0].endswith("nmap -sV alvo")
    assert len(result.findings) == 1
    assert result.findings[0].title == "HTTP exposto"
    assert result.exit_code == EXIT_FINDINGS

    # o dual-graph foi persistido em runs_dir/<run>/graph.json
    graph_files = list(tmp_path.glob("*/graph.json"))
    assert len(graph_files) == 1
    graph = GraphStore.load(graph_files[0]).graph
    # asset-alvo semeado + service descoberto pelo recon
    assert any(a.value == "http://alvo.local" for a in graph.assets.values())
    assert any(a.value == "alvo:80" for a in graph.assets.values())
    # uma tarefa recon fechada + attempt gravado + finding no grafo
    assert len(graph.tarefas) == 1
    tarefa = next(iter(graph.tarefas.values()))
    assert tarefa.role == "recon"
    assert tarefa.status.value == "done"
    assert len(graph.attempts) == 1
    assert graph.attempts[0].outcome.value == "success"
    assert len(graph.findings) == 1


def test_scan_single_agente_ainda_funciona(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, _patch_io
) -> None:
    # quick ⇒ caminho single-agent, sem dual-graph em disco (balanced/deep sobem o time)
    settings = Settings(require_authorization=False, runs_dir=tmp_path)

    def only_finish(model, messages, **k):
        return _message([_tc("c1", "finish", {"summary": "nada encontrado"})])

    monkeypatch.setattr(litellm, "completion", only_finish)  # sobrepõe o scripted
    result = execute_scan(
        ScanRequest(target="http://x.local", non_interactive=True, scan_mode="quick"),
        settings=settings,
    )
    assert result.findings == []
    assert list(tmp_path.glob("*/graph.json")) == []
