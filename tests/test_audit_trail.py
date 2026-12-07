"""Testes da trilha de auditoria imutavel (O-010): hash-chain no sink JSONL."""

from __future__ import annotations

import json
from pathlib import Path

from anubis.core.events import JsonlSink, verify_chain


def test_hash_chain_intacto(tmp_path: Path) -> None:
    p = tmp_path / "transcript.jsonl"
    sink = JsonlSink(p)
    sink.emit("scan_start", target="x")
    worker = sink.bind("recon-1")  # irmao: mesma cadeia, mesmo arquivo
    worker.emit("tool_call", tool="nmap")
    sink.emit("scan_end", status="completed")

    ok, line = verify_chain(p)
    assert ok is True
    assert line is None

    # seq cresce 1..N e prev_hash encadeia
    records = [json.loads(ln) for ln in p.read_text(encoding="utf-8").splitlines()]
    assert [r["seq"] for r in records] == [1, 2, 3]
    assert records[0]["prev_hash"] == ""
    assert records[1]["prev_hash"] == records[0]["hash"]
    assert records[2]["prev_hash"] == records[1]["hash"]


def test_adulteracao_de_linha_quebra_a_cadeia(tmp_path: Path) -> None:
    p = tmp_path / "t.jsonl"
    sink = JsonlSink(p)
    sink.emit("a", x=1)
    sink.emit("b", x=2)
    sink.emit("c", x=3)

    lines = p.read_text(encoding="utf-8").splitlines()
    rec = json.loads(lines[1])
    rec["x"] = 999  # adultera o conteudo da 2a linha, mantendo o hash antigo
    lines[1] = json.dumps(rec, ensure_ascii=False)
    p.write_text("\n".join(lines) + "\n", encoding="utf-8")

    ok, line = verify_chain(p)
    assert ok is False
    assert line == 2  # a verificacao aponta exatamente a linha adulterada


def test_sink_redige_segredos_e_cadeia_continua_valida(tmp_path: Path) -> None:
    """S-006: o sink mascara segredos antes de escrever e o hash-chain segue valido."""
    p = tmp_path / "transcript.jsonl"
    sink = JsonlSink(p)
    sink.emit("tool_output", output="login ok, token=abc123def456ghi0")

    content = p.read_text(encoding="utf-8")
    assert "abc123def456" not in content  # segredo mascarado em disco
    assert "[REDACTED]" in content

    ok, _ = verify_chain(p)
    assert ok is True  # o hash cobre o conteudo JA redigido


def test_remocao_de_linha_quebra_a_cadeia(tmp_path: Path) -> None:
    p = tmp_path / "t.jsonl"
    sink = JsonlSink(p)
    for i in range(4):
        sink.emit("ev", i=i)
    lines = p.read_text(encoding="utf-8").splitlines()
    del lines[1]  # remove a 2a linha: a 3a deixa de encadear
    p.write_text("\n".join(lines) + "\n", encoding="utf-8")

    ok, _ = verify_chain(p)
    assert ok is False
