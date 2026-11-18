"""Contexto de execução das tools (camada ②).

As tools são funções simples registradas via ``@tool`` (ver anubis.tools.base) e
não recebem o estado do scan nos argumentos - esse estado (sandbox, proxy, coletor
de findings, notas) vive num :class:`ToolContext` ligado à tarefa corrente através
de um ``contextvars.ContextVar``. O runner instala o contexto antes de rodar o loop
agêntico; as tools o leem via :func:`current_context`.
"""

from __future__ import annotations

import contextvars
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from anubis.graph.models import Finding
    from anubis.proxy.recorder import Recorder
    from anubis.sandbox.docker import Sandbox


@dataclass
class ToolContext:
    """Estado da tarefa visível para as tools durante um scan."""

    sandbox: Sandbox | None = None
    recorder: Recorder | None = None
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def add_finding(self, finding: Finding) -> None:
        self.findings.append(finding)

    def add_note(self, note: str) -> None:
        self.notes.append(note)


_CURRENT: contextvars.ContextVar[ToolContext | None] = contextvars.ContextVar(
    "anubis_tool_context", default=None
)


def current_context() -> ToolContext:
    """Devolve o contexto ativo ou levanta se nenhum foi instalado."""
    ctx = _CURRENT.get()
    if ctx is None:
        raise RuntimeError("nenhum ToolContext ativo - o runner deve instalá-lo antes das tools.")
    return ctx


def set_context(ctx: ToolContext | None) -> contextvars.Token[ToolContext | None]:
    """Instala ``ctx`` como contexto ativo; devolve o token para restauração."""
    return _CURRENT.set(ctx)


def reset_context(token: contextvars.Token[ToolContext | None]) -> None:
    _CURRENT.reset(token)
