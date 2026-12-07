"""Contrato e registro das tools dos agentes (camada ②).

Cada tool é um callable registrado por nome via @tool. Os agentes recebem apenas
o subconjunto do seu papel (anubis.agents.roles.ROLE_TOOLS).
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

#: Uma tool é qualquer callable que devolve uma string (a saída para o agente).
#: A assinatura concreta varia por tool (ver anubis.tools.builtin); o loop resolve
#: os argumentos a partir do schema de cada tool.
type ToolFn = Callable[..., str]


@dataclass
class Tool:
    name: str
    description: str
    fn: ToolFn
    #: Schema JSON (estilo OpenAI ``parameters``) das tools registradas em runtime,
    #: como as tools remotas de MCP (anubis.mcp.client). Tools builtin mantêm o schema
    #: estático em anubis.agents.factory; para elas isto fica ``None``.
    schema: dict[str, Any] | None = None


_REGISTRY: dict[str, Tool] = {}


def tool(name: str, description: str) -> Callable[[ToolFn], ToolFn]:
    """Decorator que registra uma tool no catálogo global."""

    def deco(fn: ToolFn) -> ToolFn:
        _REGISTRY[name] = Tool(name=name, description=description, fn=fn)
        return fn

    return deco


def register(
    name: str,
    description: str,
    fn: ToolFn,
    *,
    schema: dict[str, Any] | None = None,
) -> Tool:
    """Registra (ou sobrescreve) uma tool em runtime e a devolve.

    Usado por tools criadas dinamicamente, como as remotas de servidores MCP, que
    carregam o próprio schema JSON em vez de depender do catálogo estático.
    """
    reg = Tool(name=name, description=description, fn=fn, schema=schema)
    _REGISTRY[name] = reg
    return reg


def unregister(name: str) -> None:
    """Remove uma tool do catálogo (no-op se não existir)."""
    _REGISTRY.pop(name, None)


def get_tool(name: str) -> Tool:
    return _REGISTRY[name]


def registry() -> dict[str, Tool]:
    return dict(_REGISTRY)
