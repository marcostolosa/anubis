"""Egress: infra das ferramentas liberada para todos; OSINT web so para o researcher.

Bug: o gate bloqueava TODO destino externo, matando (a) a infra que as tools precisam
para funcionar (cvemap -> api.pdcp.io, NVD, templates do nuclei) e (b) a pesquisa
online do researcher. Aqui garantimos as duas liberacoes, sem abrir SSRF.
"""

from __future__ import annotations

from collections.abc import Callable

import pytest

from anubis.guard import scope as scope_mod
from anubis.guard.scope import Scope
from anubis.guard.target_gate import check_command


@pytest.fixture(autouse=True)
def _no_portal_dns(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(scope_mod, "_resolve_ips", lambda _h: ())


def _res(mapping: dict[str, list[str]]) -> Callable[[str], list[str]]:
    return lambda h: mapping.get(h, [])


def _scope(**kw: object) -> Scope:
    base: dict[str, object] = {"client": "c", "authorized_by": "x"}
    base.update(kw)
    return Scope(**base)  # type: ignore[arg-type]


def test_infra_das_ferramentas_liberada_para_todos() -> None:
    s = _scope(in_scope=["10.129.247.123"])
    for host in ("api.pdcp.io", "services.nvd.nist.gov", "cve.org", "templates.nuclei.sh"):
        v = check_command(f"curl -s https://{host}/x", s)
        assert v.allowed is True, host


def test_researcher_acessa_web_publica_para_osint() -> None:
    s = _scope(in_scope=["10.129.247.123"])
    r = _res({"crt.sh": ["1.2.3.4"]})
    # Agente comum: negado (destino fora do escopo).
    assert check_command("curl https://crt.sh/?q=htb", s, resolver=r, strict=True).allowed is False
    # Researcher (allow_web): liberado.
    v = check_command("curl https://crt.sh/?q=htb", s, resolver=r, allow_web=True)
    assert v.allowed is True


def test_researcher_nao_pivota_para_rede_interna() -> None:
    s = _scope(in_scope=["10.129.247.123"])
    # IP privado fora do escopo: negado mesmo com allow_web (anti-SSRF).
    assert check_command("curl http://192.168.0.1/", s, allow_web=True).allowed is False
    # Metadata de nuvem: negado.
    assert check_command("curl http://169.254.169.254/latest/", s, allow_web=True).allowed is False
    # Hostname publico que resolve para IP interno: negado.
    r = _res({"intra.evil.test": ["10.0.0.5"]})
    v = check_command("curl http://intra.evil.test/", s, resolver=r, allow_web=True)
    assert v.allowed is False


def test_out_of_scope_precede_allow_web() -> None:
    s = _scope(in_scope=["10.129.247.123"], out_of_scope=["*.evil.test"])
    assert check_command("curl https://x.evil.test/", s, allow_web=True).allowed is False
