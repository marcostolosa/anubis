"""Offloading recuperavel de outputs grandes de ferramenta (P-003).

Saidas volumosas de scanner (``nmap -A``, ``ffuf``, ``nuclei``, dumps HTTP) nao vao
cruas para o contexto do LLM: o bruto e salvo em disco com um ``output_id`` e o
agente recebe apenas um RESUMO (cabeca + cauda) mais um ponteiro. A tool
``read_output`` recupera fatias sob demanda (grep / paginacao). Sem diretorio de
evidencia (CLI sem persistencia), cai no comportamento antigo (clip da cabeca).
"""

from __future__ import annotations

import re
import secrets
from pathlib import Path
from typing import Any

from anubis.core.events import clip

#: Acima deste tamanho (chars), a saida e offloadada. Abaixo, vai inteira.
OFFLOAD_THRESHOLD = 4_000
_HEAD_LINES = 25
_TAIL_LINES = 8
#: Teto de linhas por leitura de read_output.
_READ_CAP = 1_000


def _outputs_dir(ctx: Any) -> Path | None:
    evidence_dir = getattr(ctx, "evidence_dir", None)
    if evidence_dir is None:
        return None
    d = Path(evidence_dir) / "outputs"
    d.mkdir(parents=True, exist_ok=True)
    return d


def offload_output(ctx: Any, tool_name: str, output: str) -> str:
    """Resumo + ponteiro para saida grande; a saida inteira fica salva em disco.

    Pequena (<= OFFLOAD_THRESHOLD) ou sem onde persistir: devolve como antes.
    """
    if len(output) <= OFFLOAD_THRESHOLD:
        return output
    d = _outputs_dir(ctx)
    if d is None:
        return clip(output, OFFLOAD_THRESHOLD)
    output_id = f"{_slug(tool_name)}-{secrets.token_hex(4)}"
    (d / f"{output_id}.txt").write_text(output, encoding="utf-8", errors="replace")
    lines = output.splitlines()
    parts = [
        f"[output grande offloadado: id={output_id} - {len(lines)} linhas, {len(output)} chars]",
        "\n".join(lines[:_HEAD_LINES]),
    ]
    if len(lines) > _HEAD_LINES + _TAIL_LINES:
        omitted = len(lines) - _HEAD_LINES - _TAIL_LINES
        parts.append(f"...[{omitted} linhas omitidas no contexto - veja no disco]...")
        parts.append("\n".join(lines[-_TAIL_LINES:]))
    parts.append(
        f"[use read_output('{output_id}', grep=?, offset=?, limit=?) para ler o resto sob demanda]"
    )
    return "\n".join(parts)


def read_offloaded(
    ctx: Any, output_id: str, grep: str = "", offset: int = 0, limit: int = 200
) -> str:
    """Le uma fatia (grep + paginacao por linha) de uma saida offloadada."""
    d = _outputs_dir(ctx)
    if d is None:
        return "[read_output] sem diretorio de evidencia nesta sessao."
    if not output_id.strip():
        ids = sorted(p.stem for p in d.glob("*.txt"))
        if not ids:
            return "[read_output] nenhuma saida offloadada ainda (rode o comando primeiro)."
        return "[read_output] informe output_id. Disponiveis:\n" + "\n".join(ids[-30:])
    safe = _slug(output_id)
    path = d / f"{safe}.txt"
    if not path.exists():
        return f"[read_output] output_id desconhecido: {output_id}"
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    if grep:
        try:
            rx = re.compile(grep)
            lines = [ln for ln in lines if rx.search(ln)]
        except re.error:
            lines = [ln for ln in lines if grep in ln]
    total = len(lines)
    offset = max(0, int(offset))
    limit = max(1, min(int(limit), _READ_CAP))
    chunk = lines[offset : offset + limit]
    filt = f" casando /{grep}/" if grep else ""
    shown = offset + len(chunk)
    header = f"[read_output {safe}: {total} linha(s){filt}, mostrando {offset}..{shown}]"
    return header + "\n" + "\n".join(chunk)


def _slug(value: str) -> str:
    """Sanitiza um id/nome para nome de arquivo (evita path traversal)."""
    return re.sub(r"[^A-Za-z0-9_.-]", "", value) or "output"
