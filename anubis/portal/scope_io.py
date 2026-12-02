"""Ponte entre a RoE do portal e ``anubis.guard.scope.Scope``.

O portal nunca contorna o guard: constroi um :class:`Scope` a partir da RoE do
engajamento, valida localmente (feedback imediato ao consultor) e grava um
arquivo de escopo YAML que o motor (``execute_scan``) revalida de forma
independente com ``require_authorization``.
"""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

import yaml

from anubis.guard.scope import Scope
from anubis.portal.models import RoE


def scope_from_roe(roe: RoE) -> Scope:
    """Materializa um :class:`Scope` a partir da RoE do engajamento."""
    return Scope(
        client=roe.client,
        in_scope=list(roe.in_scope),
        out_of_scope=list(roe.out_of_scope),
        window=roe.window,
        timezone=roe.timezone,
        authorized_by=roe.authorized_by,
        expand_on_pivot=roe.expand_on_pivot,
    )


def validate_roe(roe: RoE) -> str | None:
    """Devolve ``None`` se a RoE e completa e a janela e parseavel, senao o motivo."""
    scope = scope_from_roe(roe)
    if not scope.is_valid():
        return "RoE incompleta: exige client, ao menos 1 alvo in_scope e authorized_by."
    _active, reason = scope.window_status()
    # A janela pode estar fora do horario agora (ainda valida como RoE); so barramos
    # formatos invalidos, nao janelas inativas.
    bad_formats = ("formato de janela", "janela de datas invalida", "janela diaria invalida")
    if reason.startswith(bad_formats):
        return f"janela invalida: {reason}"
    return None


def authorize_target(roe: RoE, target: str, now: datetime | None = None) -> str | None:
    """Pre-checa alvo contra a RoE (escopo + janela). ``None`` = autorizado."""
    scope = scope_from_roe(roe)
    if not scope.is_valid():
        return "RoE incompleta para autorizar o alvo."
    active, reason = scope.window_status(now)
    if not active:
        return f"fora da janela autorizada: {reason}"
    if not scope.allows(target):
        return f"alvo fora de escopo: {target}"
    return None


def write_scope_file(roe: RoE, path: Path) -> Path:
    """Grava a RoE como arquivo de escopo YAML lido por ``Scope.load``."""
    data: dict[str, object] = {
        "client": roe.client,
        "in_scope": list(roe.in_scope),
        "out_of_scope": list(roe.out_of_scope),
        "authorized_by": roe.authorized_by,
        "timezone": roe.timezone,
        "expand_on_pivot": roe.expand_on_pivot,
    }
    if roe.window is not None:
        data["window"] = roe.window
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(data, sort_keys=False, allow_unicode=True), encoding="utf-8")
    return path
