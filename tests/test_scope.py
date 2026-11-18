"""Testes do Scope: carga/validação de RoE e casamento de alvo (host/CIDR/glob)."""

from __future__ import annotations

from pathlib import Path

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
    assert Scope(client="Acme", in_scope=["x.com"], authorized_by="z").is_valid()
    assert not Scope(client="", in_scope=["x.com"], authorized_by="z").is_valid()
    assert not Scope(client="Acme", in_scope=[], authorized_by="z").is_valid()
    assert not Scope(client="Acme", in_scope=["x.com"], authorized_by=None).is_valid()


def test_allows_glob_de_subdominio(tmp_path: Path) -> None:
    scope = Scope.load(_write(tmp_path))
    assert scope.allows("https://api.example.com/v1/users")
    assert scope.allows("shop.example.com")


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
