"""Testes do Tool-RAG (projecao lexical do toolset)."""

from __future__ import annotations

from anubis.agents.toolrag import project_tools


def test_catalogo_pequeno_passa_inteiro() -> None:
    names = ("thinking", "shell", "finish", "nmapish")
    assert project_tools(names, {}, "qualquer", topk=12) == names


def test_core_sempre_mantido_e_topk_limita_nao_core() -> None:
    names = ("thinking", "shell", "finish", "alpha", "beta", "gamma")
    descs = {
        "alpha": "scanner de rede nmap portas",
        "beta": "fuzzing web ffuf diretorios",
        "gamma": "relatorio pdf export",
    }
    out = project_tools(names, descs, "nmap portas rede", topk=1)
    # core intacto
    for core in ("thinking", "shell", "finish"):
        assert core in out
    # so a nao-core mais relevante (alpha) sobra entre as 3
    assert "alpha" in out
    assert "beta" not in out and "gamma" not in out
    # ordem original preservada
    assert list(out) == [n for n in names if n in out]


def test_sem_query_nao_poda() -> None:
    names = ("thinking", "a", "b", "c", "d", "e", "f")
    assert project_tools(names, {}, "", topk=1) == names
