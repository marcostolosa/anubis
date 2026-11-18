"""Contrato e registro das tools dos agentes (camada ②).

Cada tool é um callable registrado por nome via @tool. Os agentes recebem apenas
o subconjunto do seu papel (anubis.agents.roles.ROLE_TOOLS).
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

#: Uma tool é qualquer callable que devolve uma string (a saída para o agente).
#: A assinatura concreta varia por tool (ver anubis.tools.builtin); o loop resolve
#: os argumentos a partir do schema de cada tool.
type ToolFn = Callable[..., str]


@dataclass
class Tool:
    name: str
    description: str
    fn: ToolFn


_REGISTRY: dict[str, Tool] = {}


def tool(name: str, description: str) -> Callable[[ToolFn], ToolFn]:
    """Decorator que registra uma tool no catálogo global."""

    def deco(fn: ToolFn) -> ToolFn:
        _REGISTRY[name] = Tool(name=name, description=description, fn=fn)
        return fn

    return deco


def get_tool(name: str) -> Tool:
    return _REGISTRY[name]


def registry() -> dict[str, Tool]:
    return dict(_REGISTRY)
