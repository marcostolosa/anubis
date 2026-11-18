"""Testes do system prompt: papel, escopo e precedência do guard."""

from __future__ import annotations

from anubis.agents.factory import _render_system_prompt
from anubis.agents.roles import Role


def _prompt(**kwargs) -> str:
    return _render_system_prompt(
        Role.ORCHESTRATOR, "example.com (autorizado, janela 02:00-06:00)", ["thinking"], **kwargs
    )


def test_escopo_do_guard_aparece_no_prompt() -> None:
    prompt = _prompt()
    assert "example.com" in prompt
    assert "anubis.guard.scope" in prompt


def test_guard_sobrescreve_instrucao_do_usuario() -> None:
    """O prompt precisa dizer, em texto, que o guard é a autoridade final."""
    prompt = _prompt()
    assert "única autoridade" in prompt
    assert "não é\n  autorização" in prompt or "não é autorização" in prompt


def test_exclusao_vale_do_inicio_ao_fim() -> None:
    prompt = _prompt()
    assert "Exclusão manda" in prompt
    assert "fora é fora" in prompt
    assert "Empate vira fora" in prompt


def test_estrutura_do_scope_do_strix_preservada() -> None:
    prompt = _prompt(
        authorized_targets=[
            {"type": "domain", "value": "example.com", "workspace_path": "/work/acme"},
            {"type": "url", "value": "https://api.example.com"},
        ],
        mcp_connections=["caido"],
    )
    assert "ALVOS AUTORIZADOS" in prompt
    assert "domain: example.com (workspace: /work/acme)" in prompt
    assert "url: https://api.example.com" in prompt
    assert "CONEXÕES MCP ATIVAS" in prompt
    assert "- caido" in prompt


def test_sem_alvos_nao_emite_secao_vazia() -> None:
    prompt = _prompt()
    assert "ALVOS AUTORIZADOS" not in prompt
    assert "CONEXÕES MCP ATIVAS" not in prompt


def test_comentario_de_proveniencia_nao_vaza() -> None:
    prompt = _prompt()
    assert "Portado de" not in prompt
