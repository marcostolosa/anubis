"""Tool `ask_operator` - o agente master conversa com o operador/analista.

Permite ao master (orchestrator) fazer uma pergunta ao operador pelo chat do portal
e BLOQUEAR ate receber a resposta (ou o operador encerrar). E o canal de parceria:
alinhar objetivo, pedir credencial/autorizacao, decidir rumo quando um agente falha.

O canal vive no ``ToolContext`` (events + poll_inbox + should_terminate), instalado
pelo runner na sessao do portal. Sem canal (CLI/worker), devolve uma mensagem clara
em vez de bloquear.
"""

from __future__ import annotations

import time

from anubis.tools.base import tool
from anubis.tools.context import current_context


@tool(
    "ask_operator",
    "Pergunta ao operador/analista pelo chat e aguarda a resposta (parceria). "
    "Use para alinhar rumo, pedir decisao ou quando precisar de input humano.",
)
def ask_operator(question: str, timeout_s: int = 1800) -> str:
    ctx = current_context()
    q = question.strip()
    if not q:
        return "[ask_operator] pergunta vazia."
    if ctx.poll_inbox is None:
        return (
            "[ask_operator] canal com o operador indisponivel nesta sessao "
            "(CLI/sub-agente). Siga com a melhor decisao autonoma dentro do escopo."
        )
    if ctx.events is not None:
        ctx.events.emit("ask_operator", question=q)
    deadline = time.monotonic() + max(1, int(timeout_s))
    while time.monotonic() < deadline:
        if ctx.should_terminate is not None and ctx.should_terminate():
            return "[ask_operator] sessao encerrada pelo operador antes da resposta."
        replies = ctx.poll_inbox()
        if replies:
            return "resposta do operador: " + " | ".join(r.strip() for r in replies if r.strip())
        time.sleep(1.0)
    return (
        "[ask_operator] sem resposta do operador no tempo previsto; "
        "siga com a melhor decisao autonoma dentro do escopo e registre a pendencia."
    )
