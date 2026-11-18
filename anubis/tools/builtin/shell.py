"""Tool `shell` — executa comandos DENTRO do sandbox (nunca no host).

A execução real vai pelo ``anubis.sandbox`` (Docker exec). Antes de rodar, o
approval gate (``anubis.guard.approval``) faz uma checagem mínima; comandos
negados não chegam ao sandbox.
"""

from __future__ import annotations

from anubis.guard import approval
from anubis.tools.base import tool
from anubis.tools.context import current_context


@tool("shell", "Executa um comando no sandbox Kali e retorna stdout/stderr.")
def shell(command: str, timeout: int = 120) -> str:
    verdict = approval.check(command)
    if not verdict.allowed:
        return f"[approval:deny] comando recusado ({verdict.decider.value}): {verdict.reason}"

    ctx = current_context()
    if ctx.sandbox is None:
        return "[erro] sandbox indisponível nesta sessão."

    result = ctx.sandbox.exec(command, timeout=timeout)
    body = result.output or "(sem saída)"
    return f"[exit={result.exit_code}]\n{body}"
