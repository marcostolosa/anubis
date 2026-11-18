"""Tool `shell` — executa comandos DENTRO do sandbox (nunca no host).

Skeleton: a execução real vai pelo anubis.sandbox (Docker exec), com o guard
aplicando approval/noise antes de rodar (fase 1/4).
"""

from __future__ import annotations

from anubis.tools.base import tool


@tool("shell", "Executa um comando no sandbox Kali e retorna stdout/stderr.")
def shell(command: str, timeout: int = 120) -> str:
    # TODO(fase 1): anubis.sandbox.docker.exec_in_sandbox(command, timeout)
    # TODO(fase 4): anubis.guard.approval.check(command) antes de executar.
    raise NotImplementedError("shell tool — skeleton (fase 1).")
