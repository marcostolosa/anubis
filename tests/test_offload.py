"""Testes do offloading recuperavel de outputs grandes (P-003)."""

from __future__ import annotations

import re
from pathlib import Path
from types import SimpleNamespace

from anubis.core.offload import OFFLOAD_THRESHOLD, offload_output, read_offloaded


def _big() -> str:
    return "\n".join(f"linha {i} conteudo do scan" for i in range(2000))


def test_offload_salva_bruto_e_devolve_resumo_com_ponteiro(tmp_path: Path) -> None:
    ctx = SimpleNamespace(evidence_dir=tmp_path)
    big = _big()
    assert len(big) > OFFLOAD_THRESHOLD

    summary = offload_output(ctx, "nmap", big)
    assert "offloadado" in summary
    assert "read_output(" in summary
    assert len(summary) < len(big)  # o LLM recebe bem menos

    # o bruto foi salvo inteiro em disco
    files = list((tmp_path / "outputs").glob("*.txt"))
    assert len(files) == 1
    assert files[0].read_text(encoding="utf-8") == big


def test_read_output_grep_e_paginacao(tmp_path: Path) -> None:
    ctx = SimpleNamespace(evidence_dir=tmp_path)
    summary = offload_output(ctx, "ffuf", _big())
    oid = re.search(r"id=([\w.-]+)", summary).group(1)

    grepped = read_offloaded(ctx, oid, grep="linha 1500 ")
    assert "linha 1500 " in grepped
    assert "linha 1 conteudo" not in grepped.split("\n", 1)[1]

    page = read_offloaded(ctx, oid, offset=0, limit=5)
    assert "linha 0 conteudo" in page
    assert "linha 100 conteudo" not in page


def test_read_output_id_desconhecido(tmp_path: Path) -> None:
    ctx = SimpleNamespace(evidence_dir=tmp_path)
    assert "desconhecido" in read_offloaded(ctx, "nao-existe")


def test_read_output_bloqueia_path_traversal(tmp_path: Path) -> None:
    ctx = SimpleNamespace(evidence_dir=tmp_path)
    out = read_offloaded(ctx, "../../etc/passwd")
    assert "desconhecido" in out  # id sanitizado, nao escapa do diretorio


def test_offload_pequeno_passa_inteiro(tmp_path: Path) -> None:
    ctx = SimpleNamespace(evidence_dir=tmp_path)
    assert offload_output(ctx, "shell", "saida curta") == "saida curta"
    # saida pequena nao e salva em disco
    outdir = tmp_path / "outputs"
    assert not outdir.exists() or list(outdir.glob("*.txt")) == []


def test_offload_sem_evidence_dir_cai_no_clip() -> None:
    ctx = SimpleNamespace(evidence_dir=None)
    out = offload_output(ctx, "shell", "x" * 10_000)
    assert len(out) <= OFFLOAD_THRESHOLD + 64  # clipado, nao salvo
