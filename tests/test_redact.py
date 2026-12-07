"""Testes da redacao de segredos (S-006)."""

from __future__ import annotations

from anubis.guard.redact import MASK, redact_secrets, redact_value


def test_redige_api_key() -> None:
    out = redact_secrets("config: sk-abc123def456ghi789jkl0mno")
    assert MASK in out
    assert "sk-abc123" not in out


def test_redige_password_assignment() -> None:
    out = redact_secrets('password="s3nh4-super-secreta"')
    assert MASK in out
    assert "s3nh4-super" not in out


def test_redige_token_e_bearer() -> None:
    assert MASK in redact_secrets("token=abc123def456ghi")
    assert MASK in redact_secrets("Authorization: Bearer abcdef0123456789abcdef0123")


def test_redige_aws_key() -> None:
    assert MASK in redact_secrets("AKIAIOSFODNN7EXAMPLE")


def test_nao_mexe_em_texto_normal() -> None:
    t = "nmap achou a porta 80 aberta no host alvo.example.com"
    assert redact_secrets(t) == t


def test_redact_value_recursivo() -> None:
    data = {"a": "token=segredo123", "b": ["Bearer abcdef0123456789abcdef0123"], "n": 42}
    red = redact_value(data)
    assert MASK in red["a"]
    assert MASK in red["b"][0]
    assert red["n"] == 42
