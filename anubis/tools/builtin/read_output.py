"""Tool `read_output` - le fatias de uma saida grande offloadada (P-003).

Saidas volumosas de scanner sao salvas em disco com um ``output_id`` e entregues ao
agente como resumo + ponteiro (ver ``anubis.core.offload``). Esta tool recupera o
bruto sob demanda - por grep (filtra linhas) e/ou paginacao (offset/limit) - em vez
de re-despejar tudo no contexto.
"""

from __future__ import annotations

from anubis.core.offload import read_offloaded
from anubis.tools.base import tool
from anubis.tools.context import current_context


@tool(
    "read_output",
    "Le trechos de uma saida grande salva em disco (por output_id). "
    "grep filtra linhas (regex), offset/limit paginam. Use em vez de rodar o comando de novo.",
)
def read_output(output_id: str = "", grep: str = "", offset: int = 0, limit: int = 200) -> str:
    ctx = current_context()
    return read_offloaded(ctx, output_id, grep=grep, offset=offset, limit=limit)
