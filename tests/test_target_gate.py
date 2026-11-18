"""Testes do target gate (escopo por comando)."""

from __future__ import annotations

import pytest

from anubis.guard.scope import Scope
from anubis.guard.target_gate import check_command, extract_targets


def _scope(**kwargs) -> Scope:
    base = {
        "client": "ACME",
        "in_scope": ["example.com", "*.example.com", "10.0.0.0/24"],
        "out_of_scope": ["admin.example.com"],
        "window": "02:00-06:00",
        "authorized_by": "ciso@acme.test",
    }
    base.update(kwargs)
    return Scope(**base)


def test_alvo_in_scope_passa() -> None:
    verdict = check_command("curl -s https://www.example.com/login", _scope())
    assert verdict.allowed, verdict.reason
    assert "www.example.com" in verdict.targets


def test_alvo_fora_do_escopo_e_negado() -> None:
    verdict = check_command("nmap -sV 8.8.8.8", _scope())
    assert not verdict.allowed
    assert verdict.offenders == ["8.8.8.8"]
    assert "fora do escopo" in verdict.reason


def test_exclusao_tem_precedencia_sobre_in_scope() -> None:
    """admin.example.com casa o glob *.example.com, mas está excluído."""
    verdict = check_command("ffuf -u https://admin.example.com/FUZZ", _scope())
    assert not verdict.allowed
    assert verdict.offenders == ["admin.example.com"]


def test_exclusao_vale_em_qualquer_ponto_do_engajamento() -> None:
    """Mesmo comando, mesma resposta: o gate não 'esquece' a exclusão."""
    scope = _scope()
    for _ in range(3):
        assert not check_command("curl https://admin.example.com", scope).allowed


def test_cidr_in_scope() -> None:
    assert check_command("nmap -p- 10.0.0.7", _scope()).allowed
    assert not check_command("nmap -p- 10.0.0.300", _scope()).allowed


def test_infra_de_toolchain_e_liberada() -> None:
    verdict = check_command("pip install requests && git clone https://github.com/x/y", _scope())
    assert verdict.allowed, verdict.reason


def test_nome_de_arquivo_nao_vira_host() -> None:
    targets = extract_targets("semgrep --config auto -o report.json /tmp/out.txt")
    assert "report.json" not in targets
    assert "out.txt" not in targets
    assert check_command("cat scan.yaml > result.sarif", _scope()).allowed


def test_comando_sem_rede_passa() -> None:
    verdict = check_command("ls -la /workspace && grep -rn TODO .", _scope())
    assert verdict.allowed
    assert verdict.targets == []


def test_sem_escopo_gate_inativo() -> None:
    verdict = check_command("curl https://qualquer.coisa", None)
    assert verdict.allowed
    assert "gate inativo" in verdict.reason


def test_loopback_liberado() -> None:
    assert check_command("curl http://127.0.0.1:8080/health", _scope()).allowed


def test_multiplos_offenders_no_mesmo_comando() -> None:
    verdict = check_command("curl https://example.com; curl https://evil.test", _scope())
    assert not verdict.allowed
    assert verdict.offenders == ["evil.test"]


def test_ipv6_loopback_liberado() -> None:
    assert check_command("curl http://[::1]:9000", _scope()).allowed


def test_shell_usa_o_gate_antes_do_sandbox() -> None:
    """Integração: com escopo ativo, shell nega antes de precisar do sandbox."""
    from anubis.tools.builtin.shell import shell
    from anubis.tools.context import ToolContext, reset_context, set_context

    token = set_context(ToolContext(sandbox=None, scope=_scope()))
    try:
        denied = shell("curl -s https://evil.test/x")
        assert denied.startswith("[scope:deny]")
        # in-scope sem sandbox chega na checagem seguinte, não no gate
        allowed = shell("curl -s https://example.com")
        assert "sandbox indisponível" in allowed
    finally:
        reset_context(token)


def test_gate_desligado_no_contexto() -> None:
    from anubis.tools.builtin.shell import shell
    from anubis.tools.context import ToolContext, reset_context, set_context

    token = set_context(ToolContext(sandbox=None, scope=_scope(), target_gate=False))
    try:
        out = shell("curl -s https://evil.test/x")
        assert "scope:deny" not in out
        assert "sandbox indisponível" in out
    finally:
        reset_context(token)


@pytest.mark.parametrize(
    "command, expected",
    [
        ("curl -H 'Host: evil.test' https://example.com", "evil.test"),
        ("wget http://user:pass@evil.test/x", "evil.test"),
        ("ping -c1 192.168.0.1", "192.168.0.1"),
        ("curl https://example.com:8443/api", "example.com"),
    ],
)
def test_extracao_de_destinos(command: str, expected: str) -> None:
    assert expected in extract_targets(command)
