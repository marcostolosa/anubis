"""ANUBIS :: tools/builtin

Importar este pacote registra as tools builtin no catálogo global
(``anubis.tools.base.registry``) via o decorator ``@tool``.
"""

from __future__ import annotations

from anubis.tools.builtin import finish, notes, shell, thinking

__all__ = ["finish", "notes", "shell", "thinking"]
