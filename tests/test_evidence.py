"""Evidencia de PoC: print de terminal p/ PoC NAO-WEB e recusa de tela branca.

A tool ``screenshot`` precisa provar acesso nao-web (RDP/SSH/shell/flag) sem depender
de fotografar um navegador vazio (que sai BRANCO). Com ``command``/``text`` ela roda/recebe
a saida e renderiza um print de terminal legivel; sem nenhuma pagina real ela RECUSA
gravar prova inutil.
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import Any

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


def test_text_mode_renderiza_print_de_terminal(tmp_path: Path) -> None:
    sb = _FakeSandbox(png_size=20000)  # terminal cheio: PNG grande, nao-branco
    bound: list[str] = []
    recorder = SimpleNamespace(bind=lambda fid, ref: bound.append(f"{fid}:{ref}"))
    token = set_context(_ctx(sb, tmp_path, recorder))
    try:
        out = screenshot(
            "rdp_access_proof", finding_id="F1", text="whoami\nroot\nhostname\njumpbox"
        )
    finally:
        reset_context(token)

    # Renderizou um HTML de terminal e o copiou para o sandbox antes do print.
    assert sb.copied_in, "deveria ter escrito o HTML de evidencia no sandbox"
    dst, data = sb.copied_in[0]
    assert dst.endswith(".src.html")
    assert b"PROVA" in data and b"root" in data
    # Fotografou via agent-browser e copiou o PNG para o host (evidencia persistida).
    assert any("agent-browser screenshot" in c for c in sb.calls)
    assert sb.copied_out, "o PNG deveria ter sido copiado para o evidence_dir"
    assert (tmp_path / "rdp_access_proof.png").exists()
    assert bound == ["F1:screenshot:rdp_access_proof.png"]
    assert "evidencia capturada" in out


def test_command_mode_passa_pelo_sandbox(tmp_path: Path) -> None:
    sb = _FakeSandbox(png_size=18000)
    token = set_context(_ctx(sb, tmp_path))
    try:
        out = screenshot("poc_root", command="whoami; hostname")
    finally:
        reset_context(token)
    # O comando de prova foi executado no sandbox e a saida entrou no HTML.
    assert any("whoami; hostname" in c for c in sb.calls)
    assert sb.copied_in and b"root" in sb.copied_in[0][1]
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
