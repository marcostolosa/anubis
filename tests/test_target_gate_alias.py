"""Alias automatico de escopo: um vhost que resolve (no sandbox) para o IP in-scope
e autorizado em tempo real pelo target gate, sem passo manual do operador.
"""

from __future__ import annotations

from collections.abc import Callable

import pytest

from anubis.guard import scope as scope_mod
from anubis.guard.scope import Scope
from anubis.guard.target_gate import check_command


@pytest.fixture(autouse=True)
def _no_portal_dns(monkeypatch: pytest.MonkeyPatch) -> None:
    # Neutraliza a resolucao DNS do portal (scope.allows) para o teste depender so do
    # resolver injetado (o do sandbox). Sem isso haveria chamada de rede real.
    monkeypatch.setattr(scope_mod, "_resolve_ips", lambda _h: ())


def _res(mapping: dict[str, list[str]]) -> Callable[[str], list[str]]:
    return lambda h: mapping.get(h, [])


def _scope(**kw: object) -> Scope:
    base: dict[str, object] = {"client": "c", "authorized_by": "x"}
    base.update(kw)
    return Scope(**base)  # type: ignore[arg-type]


def test_vhost_resolve_para_ip_in_scope_autoriza_em_runtime() -> None:
    s = _scope(in_scope=["10.129.247.123"])
    r = _res({"stream.htb": ["10.129.247.123"]})
    v = check_command("curl -s http://stream.htb/", s, resolver=r)
    assert v.allowed is True
    assert "stream.htb" in v.auto_scoped
    assert s.allows("stream.htb") is True  # memorizado no escopo
    # Proximo comando passa mesmo SEM resolver (ja esta no escopo como alias).
    v2 = check_command("ffuf -u http://stream.htb/FUZZ", s, resolver=_res({}))
    assert v2.allowed is True
    assert v2.auto_scoped == []  # nao re-adiciona


def test_host_resolve_fora_do_escopo_negado() -> None:
    s = _scope(in_scope=["10.129.247.0/24"])
    v = check_command(
        "curl http://evil.com/", s, resolver=_res({"evil.com": ["1.2.3.4"]}), strict=True
    )
    assert v.allowed is False
    assert "evil.com" in v.offenders
    assert s.allows("evil.com") is False


def test_out_of_scope_nao_vira_alias() -> None:
    s = _scope(in_scope=["10.129.247.0/24"], out_of_scope=["*.htb"])
    v = check_command("curl http://admin.htb/", s, resolver=_res({"admin.htb": ["10.129.247.50"]}))
    assert v.allowed is False  # out_of_scope tem precedencia
    assert s.allows("admin.htb") is False


def test_rebinding_para_ip_bloqueado_fora_do_escopo_negado() -> None:
    # Host in-scope por nome (dominio) que resolve para loopback NAO in-scope: negado.
    s = _scope(in_scope=["*.corp.test"])
    r = _res({"api.corp.test": ["127.0.0.1"]})
    v = check_command("curl http://api.corp.test/", s, resolver=r)
    assert v.allowed is False
    assert any("127.0.0.1" in o for o in v.offenders)
