"""Testes da compactacao de contexto (P-006): preserva ponteiros, nao e lossy cego."""

from __future__ import annotations

from anubis.core.orchestration import _trim_context


def _msgs() -> list[dict[str, object]]:
    big = "x" * 5000
    return [
        {"role": "system", "content": "sys"},
        {"role": "user", "content": "goal"},
        {"role": "assistant", "content": "turno antigo 1"},
        {
            "role": "tool",
            "tool_call_id": "c1",
            "name": "shell",
            "content": "[output grande offloadado: id=nmap-aaaa11 - 9000 linhas]" + big,
        },
        {"role": "assistant", "content": "turno antigo 2 " + big},
        {"role": "assistant", "content": "turno recente"},
    ]


def test_trim_preserva_system_goal_e_marca_com_ponteiros() -> None:
    messages = _msgs()
    _trim_context(messages, budget=2000)

    assert messages[0]["content"] == "sys"   # system preservado
    assert messages[1]["content"] == "goal"  # goal preservado

    # Cache-safe: o marcador e ANEXADO no fim (nao inserido no indice 2), para nao
    # deslocar a cauda nem quebrar o prefixo de cache.
    marker = str(messages[-1]["content"])
    assert "compactado" in marker
    assert "nmap-aaaa11" in marker  # ponteiro de output offloadado preservado
    assert "read_output" in marker

    total = sum(len(str(m.get("content", ""))) for m in messages)
    assert total <= 2000 + 600  # coube no budget (fora o marcador curto)


def test_trim_nao_mexe_quando_cabe() -> None:
    messages = [
        {"role": "system", "content": "sys"},
        {"role": "user", "content": "goal"},
        {"role": "assistant", "content": "curto"},
    ]
    before = list(messages)
    _trim_context(messages, budget=100_000)
    assert messages == before  # sem compactacao, sem marcador


def test_trim_reaproveita_ponteiros_de_marcador_anterior() -> None:
    # um marcador de compactacao antigo (com id=...) nao pode perder os ponteiros
    big = "y" * 6000
    messages = [
        {"role": "system", "content": "sys"},
        {"role": "user", "content": "goal"},
        {"role": "user", "content": "[contexto compactado ... read_output: id=ffuf-bb22]"},
        {"role": "assistant", "content": "turno " + big},
        {"role": "assistant", "content": "recente"},
    ]
    _trim_context(messages, budget=1500)
    marker = str(messages[-1]["content"])  # marcador anexado no fim (cache-safe)
    assert "ffuf-bb22" in marker  # ponteiro do marcador antigo foi carregado adiante
