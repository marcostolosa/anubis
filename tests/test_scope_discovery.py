"""Auto-descoberta de hostnames de um IP in-scope (PTR + SAN/CN do cert TLS)."""

from __future__ import annotations

from anubis.guard import scope_discovery as sd
from anubis.guard.scope import Scope


class _Res:
    def __init__(self, out: str) -> None:
        self.stdout = out


class _FakeSandbox:
    def exec(self, command: str, timeout: int = 8) -> _Res:
        if command.startswith("getent hosts"):
            return _Res("10.129.247.123   stream.htb box.stream.htb\n")
        if "openssl" in command and ":443" in command:
            return _Res(
                "Subject: C = US, O = Acme, CN = api.stream.htb\n"
                "DNS:stream.htb, DNS:*.stream.htb, DNS:cdn.stream.htb, IP Address:10.0.0.1\n"
            )
        return _Res("")


def test_names_from_cert_text() -> None:
    names = sd.names_from_cert_text(
        "CN = stream.htb\nDNS:stream.htb, DNS:*.corp.htb, DNS:api.stream.htb, IP Address:10.0.0.1"
    )
    assert "stream.htb" in names
    assert "api.stream.htb" in names
    assert "corp.htb" in names  # curinga -> apex
    assert "10.0.0.1" not in names  # IP nao e hostname


def test_names_from_ptr() -> None:
    names = sd.names_from_ptr("10.129.247.123   stream.htb box.stream.htb\n")
    assert names == {"stream.htb", "box.stream.htb"}


def test_clean_name() -> None:
    assert sd._clean_name("10.0.0.1") is None
    assert sd._clean_name("localhost") is None  # sem ponto
    assert sd._clean_name("*.corp.htb") == "corp.htb"
    assert sd._clean_name("Stream.HTB") == "stream.htb"


def test_discover_e_auto_escopa() -> None:
    names = sd.discover_hostnames(_FakeSandbox(), "10.129.247.123")
    assert {"stream.htb", "box.stream.htb", "api.stream.htb", "cdn.stream.htb"} <= set(names)

    s = Scope(client="c", in_scope=["10.129.247.123"], authorized_by="x")
    t = sd.expand_scope_async(_FakeSandbox(), s, "10.129.247.123", events=None)
    assert t is not None
    t.join(timeout=5)
    assert s.allows("stream.htb") is True
    assert s.allows("api.stream.htb") is True


def test_nao_roda_para_alvo_hostname() -> None:
    s = Scope(client="c", in_scope=["example.com"], authorized_by="x")
    # Alvo nao-IP: nada a descobrir (o nome ja e o escopo). Nao toca o sandbox.
    t = sd.expand_scope_async(
        object(),  # type: ignore[arg-type]
        s,
        "https://example.com",
        events=None,
    )
    assert t is None


def test_out_of_scope_nao_vira_alias_na_descoberta() -> None:
    s = Scope(
        client="c", in_scope=["10.129.247.123"], out_of_scope=["*.corp.htb"], authorized_by="x"
    )
    t = sd.expand_scope_async(_FakeSandbox(), s, "10.129.247.123", events=None)
    assert t is not None
    t.join(timeout=5)
    assert s.allows("stream.htb") is True
    assert s.allows("corp.htb") is False  # negado por out_of_scope, nao auto-escopado
