"""Escopo por DNS: um hostname que resolve para um IP in-scope entra no escopo.

Bug critico: com o alvo sendo um IP (ou CIDR), um vhost/hostname que aponta para
esse IP (ex.: stream.htb -> 10.129.247.123) tem que ser autorizado automaticamente.
"""

from __future__ import annotations

import pytest

from anubis.guard import scope as scope_mod
from anubis.guard.scope import Scope


def _scope(**kw: object) -> Scope:
    base = {"client": "c", "authorized_by": "x"}
    base.update(kw)
    return Scope(**base)  # type: ignore[arg-type]


def test_hostname_resolve_para_ip_in_scope(monkeypatch: pytest.MonkeyPatch) -> None:
    s = _scope(in_scope=["10.129.247.123"])
    # Nao resolve: fora do escopo.
    monkeypatch.setattr(scope_mod, "_resolve_ips", lambda _h: ())
    assert s.allows("stream.htb") is False
    # Resolve para o IP in-scope: autorizado (inclusive via URL).
    monkeypatch.setattr(scope_mod, "_resolve_ips", lambda _h: ("10.129.247.123",))
    assert s.allows("stream.htb") is True
    assert s.allows("http://stream.htb/login") is True


def test_hostname_resolve_dentro_do_cidr(monkeypatch: pytest.MonkeyPatch) -> None:
    s = _scope(in_scope=["10.129.247.0/24"])
    monkeypatch.setattr(scope_mod, "_resolve_ips", lambda _h: ("8.8.8.8",))
    assert s.allows("evil.com") is False
    monkeypatch.setattr(scope_mod, "_resolve_ips", lambda _h: ("10.129.247.50",))
    assert s.allows("box.htb") is True


def test_out_of_scope_tem_precedencia_mesmo_resolvendo(monkeypatch: pytest.MonkeyPatch) -> None:
    s = _scope(in_scope=["10.129.247.0/24"], out_of_scope=["*.htb"])
    monkeypatch.setattr(scope_mod, "_resolve_ips", lambda _h: ("10.129.247.50",))
    assert s.allows("admin.htb") is False  # negado explicitamente, apesar de resolver


def test_escopo_so_de_hostname_nao_faz_lookup(monkeypatch: pytest.MonkeyPatch) -> None:
    # Sem IP/CIDR no escopo, nao deve nem chamar o resolver (evita rede nos testes).
    called = {"n": 0}

    def _spy(_h: str) -> tuple[str, ...]:
        called["n"] += 1
        return ()

    monkeypatch.setattr(scope_mod, "_resolve_ips", _spy)
    s = _scope(in_scope=["*.example.com"])
    assert s.allows("evil.com") is False
    assert called["n"] == 0
