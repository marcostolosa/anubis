"""Tool `recall` - consulta o checkpoint de raciocinio do engajamento.

Ao CONTINUAR um engajamento, o checkpoint do run anterior (raciocinio do time,
findings provados, credenciais/assets e onde parou) fica disponivel para o master,
o planner e o researcher relerem a qualquer momento, em vez de refazer o recon.
A memoria vem do ``ToolContext`` (setada pelo runner na retomada).
"""

from __future__ import annotations

from anubis.tools.base import tool
from anubis.tools.context import current_context


@tool(
    "recall",
    "Consulta o CHECKPOINT do engajamento (memoria do time ao continuar um run): "
    "raciocinio, findings provados, credenciais/assets e onde o teste parou. Use no "
    "inicio ao CONTINUAR para retomar de onde paramos, sem refazer recon.",
)
def recall() -> str:
    ctx = current_context()
    cp = (ctx.prior_checkpoint or "").strip()
    if not cp:
        return "[recall] sem checkpoint anterior: engajamento novo, comece pelo recon."
    return cp
