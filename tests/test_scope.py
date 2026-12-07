"""Testes do Scope: carga/validação de RoE e casamento de alvo (host/CIDR/glob)."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

from anubis.guard.scope import Scope

_YAML = """\
client: Acme Corp
authorized_by: CISO Acme
window: 2026-11-01..2026-11-30
in_scope:
  - "*.example.com"
  - "10.0.0.0/8"
out_of_scope:
  - "admin.example.com"
"""


def _write(tmp_path: Path) -> Path:
    p = tmp_path / "scope.yaml"
    p.write_text(_YAML, encoding="utf-8")
    return p


def test_load_preenche_campos(tmp_path: Path) -> None:
    scope = Scope.load(_write(tmp_path))
    assert scope.client == "Acme Corp"
    assert scope.authorized_by == "CISO Acme"
    assert "*.example.com" in scope.in_scope
    assert "admin.example.com" in scope.out_of_scope


def test_is_valid_exige_client_alvo_e_assinatura() -> None:
    valid = {"window": "2026-11-01..2026-11-30", "authorized_by": "z"}
    assert Scope(client="Acme", in_scope=["x.com"], **valid).is_valid()
    assert not Scope(client="", in_scope=["x.com"], **valid).is_valid()
    assert not Scope(client="Acme", in_scope=[], **valid).is_valid()
    assert not Scope(
        client="Acme", in_scope=["x.com"], window=valid["window"], authorized_by=None
    ).is_valid()
    # Janela e OPCIONAL: sem window a RoE continua valida (cliente nao restringiu data).
    assert Scope(client="Acme", in_scope=["x.com"], authorized_by="z").is_valid()


def test_sem_janela_autoriza_qualquer_data() -> None:
    """Regra de negocio: RoE sem janela = cliente nao restringiu data = sempre ativo.

    Branco na janela nao pode bloquear o scan; o escopo (in_scope/out_of_scope)
    continua sendo enforced normalmente - so a restricao temporal some.
    """
    scope = Scope(client="Acme", in_scope=["x.com"], authorized_by="z")
    assert scope.is_valid()
    active, reason = scope.window_status(datetime(2000, 1, 1, tzinfo=ZoneInfo("UTC")))
    assert active, reason
    assert scope.is_active(datetime(2099, 12, 31, 23, 59, tzinfo=ZoneInfo("UTC")))
    # escopo ainda vale: alvo fora do in_scope continua negado
    assert scope.allows("x.com")
    assert not scope.allows("y.com")


def test_allows_glob_de_subdominio(tmp_path: Path) -> None:
    scope = Scope.load(_write(tmp_path))
    assert scope.allows("https://api.example.com/v1/users")
    assert scope.allows("shop.example.com")


def test_wildcard_cobre_o_apex() -> None:
    # Convencao de escopo: "*.dominio" tambem autoriza o proprio dominio base.
    scope = Scope(
        client="HTB",
        in_scope=["*.unclaimed.htb"],
        window="2026-11-01..2026-11-30",
        authorized_by="z",
    )
    assert scope.allows("unclaimed.htb")  # apex
    assert scope.allows("portal.unclaimed.htb")  # subdominio
    assert scope.allows("http://unclaimed.htb/login")  # apex via URL
    assert not scope.allows("unclaimed.htb.evil.com")  # nao e o apex nem subdominio


def test_allows_cidr(tmp_path: Path) -> None:
    scope = Scope.load(_write(tmp_path))
    assert scope.allows("10.1.2.3")
    assert not scope.allows("192.168.1.1")


def test_out_of_scope_tem_precedencia(tmp_path: Path) -> None:
    scope = Scope.load(_write(tmp_path))
    # casa o glob in_scope, mas está explicitamente fora de escopo
    assert not scope.allows("https://admin.example.com/")


def test_alvo_nao_listado_e_negado(tmp_path: Path) -> None:
    scope = Scope.load(_write(tmp_path))
    assert not scope.allows("https://evil.test/")


def test_janela_de_datas_inclusiva() -> None:
    scope = Scope(
        client="Acme",
        in_scope=["x.com"],
        authorized_by="z",
        window="2026-11-01..2026-11-30",
        timezone="America/Sao_Paulo",
    )
    now = datetime(2026, 11, 21, 12, tzinfo=ZoneInfo("America/Sao_Paulo"))
    assert scope.is_active(now)
    assert not scope.is_active(
        datetime(2026, 12, 1, 0, tzinfo=ZoneInfo("America/Sao_Paulo"))
    )


def test_janela_diaria_cruza_meia_noite() -> None:
    scope = Scope(
        client="Acme",
        in_scope=["x.com"],
        authorized_by="z",
        window="22:00-02:00",
        timezone="UTC",
    )
    assert scope.is_active(datetime(2026, 11, 21, 23, tzinfo=ZoneInfo("UTC")))
    assert scope.is_active(datetime(2026, 11, 22, 1, tzinfo=ZoneInfo("UTC")))
    assert not scope.is_active(datetime(2026, 11, 22, 12, tzinfo=ZoneInfo("UTC")))


def test_janela_estruturada_iso8601() -> None:
    scope = Scope(
        client="Acme",
        in_scope=["x.com"],
        authorized_by="z",
        window={
            "start": "2026-11-21T09:00:00-03:00",
            "end": "2026-11-21T18:00:00-03:00",
            "timezone": "America/Sao_Paulo",
        },
        timezone="America/Sao_Paulo",
    )
    active, reason = scope.window_status(
        datetime(2026, 11, 21, 12, tzinfo=ZoneInfo("America/Sao_Paulo"))
    )
    assert active, reason


def test_janela_invalida_falha_fechado() -> None:
    scope = Scope(
        client="Acme",
        in_scope=["x.com"],
        authorized_by="z",
        window="sempre",
    )
    active, reason = scope.window_status()
    assert not active
    assert "inválido" in reason
