"""Falsos positivos do target gate: variavel de shell no host e tokens de codigo.

Bug: o gate bloqueava comandos legitimos CONTRA o alvo in-scope porque extraia
``10.129.247.123${p}`` (fuzz de path) e tokens de codigo Python (``json.tool``,
``os.path.dirname``, ``socket.timeout``, ``s.close``) como se fossem hosts fora do
escopo.
"""

from __future__ import annotations

import pytest

from anubis.guard import scope as scope_mod
from anubis.guard.scope import Scope
from anubis.guard.target_gate import check_command, extract_targets


@pytest.fixture(autouse=True)
def _no_portal_dns(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(scope_mod, "_resolve_ips", lambda _h: ())


def _scope(**kw: object) -> Scope:
    base: dict[str, object] = {"client": "c", "authorized_by": "x"}
    base.update(kw)
    return Scope(**base)  # type: ignore[arg-type]


def test_var_de_shell_no_host_nao_bloqueia_o_alvo() -> None:
    s = _scope(in_scope=["10.129.247.123"])
    cmd = "for p in / /api /admin; do curl -s http://10.129.247.123${p}; done"
    tgts = extract_targets(cmd)
    assert "10.129.247.123" in tgts
    assert all("$" not in t for t in tgts)
    assert check_command(cmd, s).allowed is True


def test_tokens_de_codigo_nao_sao_host() -> None:
    s = _scope(in_scope=["10.129.247.123"])
    cmds = [
        "python3 -m json.tool < /tmp/x",
        'python3 -c "import os; print(os.path.dirname(x))"',
        "grep -q socket.timeout f && s.close()",
        'echo bytes.fromhex("ff")',
    ]
    for cmd in cmds:
        v = check_command(cmd, s)
        assert v.allowed is True, (cmd, v.offenders)
    assert extract_targets("python3 -m json.tool") == []
    assert extract_targets("print(os.path.dirname(x))") == []
    assert extract_targets("except socket.timeout: s.close()") == []


def test_hostname_real_e_lab_ainda_extraidos() -> None:
    assert "example.com" in extract_targets("curl example.com")
    assert "stream.htb" in extract_targets("nmap stream.htb")
    assert "api.target.io" in extract_targets("httpx api.target.io")


def test_metodos_de_socket_em_script_nao_sao_host() -> None:
    s = _scope(in_scope=["10.129.247.123"])
    script = (
        "python3 - <<'PY'\n"
        "import socket\n"
        "s = socket.socket()\n"
        "s.settimeout(5); s.connect(('x', 80)); s.sendall(b'x'); s.recv(10); s.close()\n"
        "except socket.timeout: pass\n"
        "PY"
    )
    v = check_command(script, s)
    assert v.allowed is True, v.offenders
    for tok in ("s.close", "socket.socket", "socket.timeout", "s.connect", "s.recv"):
        assert tok not in extract_targets(script)


def test_colons_de_codigo_nao_sao_ipv6() -> None:
    s = _scope(in_scope=["10.129.247.123"])
    assert check_command("echo '=== :: ==='", s).allowed is True
    assert extract_targets("printf '%s::%s' a b") == []
    assert "2001:db8::1" in extract_targets("nc 2001:db8::1 80")  # IPv6 real continua alvo


def test_placeholder_dotless_em_url_nao_e_host() -> None:
    s = _scope(in_scope=["10.129.247.123"])
    for cmd in ("curl http://ATACANTE/x", "ffuf -u http://FUZZ/p", "curl http://TARGET/"):
        v = check_command(cmd, s)
        assert v.allowed is True, (cmd, v.offenders)
    assert extract_targets("curl http://ATACANTE/x") == []


def test_url_para_dominio_fora_do_escopo_ainda_barra() -> None:
    s = _scope(in_scope=["10.129.247.123"])
    v = check_command("curl https://evil.com/x", s, strict=True)
    assert v.allowed is False
    assert "evil.com" in v.offenders
