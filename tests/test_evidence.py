"""Evidencia de PoC: print de terminal REAL p/ PoC NAO-WEB e recusa de tela branca.

A tool ``screenshot`` prova acesso nao-web (RDP/SSH/shell/flag) sem fotografar um
navegador vazio (que sai BRANCO). Com ``command`` ela RODA o comando (execucao REAL) e
fotografa um terminal com a saida de verdade; NAO existe caminho de "texto fornecido pelo
agente" (seria prova fabricada). Sem nenhuma pagina/execucao real ela RECUSA gravar prova inutil.
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from anubis.tools.builtin.evidence import screenshot
from anubis.tools.context import ToolContext, reset_context, set_context


class _FakeSandbox:
    """Sandbox de teste: registra comandos e simula o tamanho do PNG capturado."""

    def __init__(self, png_size: int) -> None:
        self.png_size = png_size
        self.calls: list[str] = []
        self.copied_in: list[tuple[str, bytes]] = []
        self.copied_out: list[str] = []

    def exec(self, command: str, timeout: int = 120) -> Any:
        self.calls.append(command)
        if "stat -c" in command:
            return SimpleNamespace(exit_code=0, output=str(self.png_size))
        return SimpleNamespace(exit_code=0, output="root\njumpbox\n")

    def copy_in(self, data: bytes, dst: str) -> None:
        self.copied_in.append((dst, data))

    def copy_out(self, src: str, dst: Any) -> None:
        self.copied_out.append(src)
        Path(dst).write_bytes(b"x" * self.png_size)


def _ctx(sandbox: _FakeSandbox, tmp_path: Path, recorder: Any = None) -> ToolContext:
    return ToolContext(
        sandbox=sandbox,  # type: ignore[arg-type]
        evidence_dir=tmp_path,
        recorder=recorder,
        target_gate=False,
        scope=None,
    )


def test_sem_caminho_de_texto_fabricado() -> None:
    # Anti-fabricacao: nao existe mais o parametro `text` (que deixava o agente fornecer
    # a "saida" a ser renderizada como prova). A prova vem SEMPRE da execucao real.
    with pytest.raises(TypeError):
        screenshot("x", text="saida inventada pelo agente")  # type: ignore[call-arg]


def test_command_mode_prova_execucao_real(tmp_path: Path) -> None:
    sb = _FakeSandbox(png_size=18000)
    bound: list[str] = []
    recorder = SimpleNamespace(bind=lambda fid, ref: bound.append(f"{fid}:{ref}"))
    token = set_context(_ctx(sb, tmp_path, recorder))
    try:
        out = screenshot("poc_root", finding_id="F1", command="whoami; hostname")
    finally:
        reset_context(token)
    # O comando RODOU no sandbox (execucao real).
    assert any("whoami; hostname" in c for c in sb.calls)
    # A prova gravada traz o COMANDO, a SAIDA real e o EXIT code - nao-fabricavel.
    _dst, data = sb.copied_in[0]
    assert b"$ whoami; hostname" in data
    assert b"root" in data  # saida real do sandbox
    assert b"[exit 0]" in data  # contexto de execucao real
    # PNG persistido no host e vinculado ao finding.
    assert (tmp_path / "poc_root.png").exists()
    assert bound == ["F1:screenshot:poc_root.png"]
    assert "evidencia capturada" in out


def test_pagina_em_branco_nao_persiste(tmp_path: Path) -> None:
    sb = _FakeSandbox(png_size=800)  # abaixo de _MIN_PNG_BYTES: tela branca
    token = set_context(_ctx(sb, tmp_path))
    try:
        out = screenshot("tentativa_rdp_no_navegador")  # sem url/command/text
    finally:
        reset_context(token)
    assert "branco" in out
    # NAO gravou prova inutil: nada copiado para o host, nenhum arquivo criado.
    assert not sb.copied_out
    assert not list(tmp_path.glob("*.png"))
