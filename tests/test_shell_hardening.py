"""Integracao dos guards de hardening no tool ``shell`` (fase 2 por codigo).

- auto-kill (``pkill -f``/killall de wrapper) e barrado antes do sandbox;
- a raia de credencial recusa um 2o brute concorrente no mesmo ``servico@host``,
  libera ao terminar e nao estorva comando comum.
"""

from __future__ import annotations

from dataclasses import dataclass

import anubis.tools.builtin  # noqa: F401 - registra as tools builtin no catalogo
from anubis.guard.approval import default_policy
from anubis.guard.cred_lane import CredentialLaneRegistry
from anubis.tools.base import get_tool
from anubis.tools.context import ToolContext, reset_context, set_context


@dataclass
class _FakeExec:
    exit_code: int = 0
    output: str = "ok"


class _FakeSandbox:
    def __init__(self) -> None:
        self.calls = 0
        self.seen: list[str] = []

    def exec(self, command: str, timeout: int = 120) -> _FakeExec:
        self.calls += 1
        self.seen.append(command)
        return _FakeExec()


class _FakeRuntime:
    """Duck-type de AgentRuntime: so o registro de raia importa para o shell."""

    def __init__(self, registry: CredentialLaneRegistry) -> None:
        self.lane_registry = registry


def _run_shell(ctx: ToolContext, command: str) -> str:
    token = set_context(ctx)
    try:
        return str(get_tool("shell").fn(command=command))
    finally:
        reset_context(token)


# -- auto-kill --------------------------------------------------------------
def test_shell_barra_pkill_f_antes_do_sandbox() -> None:
    sb = _FakeSandbox()
    ctx = ToolContext(sandbox=sb, approval_policy=default_policy())
    out = _run_shell(ctx, "pkill -f nmap")
    assert "selfkill:deny" in out
    assert sb.calls == 0


def test_shell_barra_killall_sleep() -> None:
    sb = _FakeSandbox()
    ctx = ToolContext(sandbox=sb, approval_policy=default_policy())
    out = _run_shell(ctx, "killall sleep")
    assert "selfkill:deny" in out
    assert sb.calls == 0


def test_shell_permite_kill_por_pid() -> None:
    sb = _FakeSandbox()
    ctx = ToolContext(sandbox=sb, approval_policy=default_policy())
    out = _run_shell(ctx, 'kill "$(cat job.pid)"')
    assert "exit=0" in out
    assert sb.calls == 1


# -- raia de credencial -----------------------------------------------------
def test_shell_recusa_segundo_brute_na_mesma_raia() -> None:
    reg = CredentialLaneRegistry()
    reg.try_acquire("ssh@10.10.10.5", "recon-1")  # outro worker ja brutando
    sb = _FakeSandbox()
    ctx = ToolContext(
        sandbox=sb,
        approval_policy=default_policy(),
        runtime=_FakeRuntime(reg),
        agent_name="recon-2",
    )
    out = _run_shell(ctx, "hydra -l admin -P rockyou.txt ssh://10.10.10.5")
    assert "lane:deny" in out
    assert "recon-1" in out
    assert sb.calls == 0


def test_shell_brute_roda_e_libera_a_raia() -> None:
    reg = CredentialLaneRegistry()
    sb = _FakeSandbox()
    ctx = ToolContext(
        sandbox=sb,
        approval_policy=default_policy(),
        runtime=_FakeRuntime(reg),
        agent_name="recon-1",
    )
    out = _run_shell(ctx, "hydra -l admin -P rockyou.txt ssh://10.10.10.5")
    assert "exit=0" in out
    assert sb.calls == 1
    # liberou ao terminar: a raia nao fica presa
    assert reg.owner_of("ssh@10.10.10.5") is None


def test_shell_comando_comum_nao_toca_a_raia() -> None:
    reg = CredentialLaneRegistry()
    sb = _FakeSandbox()
    ctx = ToolContext(
        sandbox=sb, approval_policy=default_policy(), runtime=_FakeRuntime(reg), agent_name="recon"
    )
    out = _run_shell(ctx, "nmap -sV 10.10.10.5")
    assert "exit=0" in out
    assert sb.calls == 1
