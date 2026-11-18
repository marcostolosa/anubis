"""Camada ⑥ - orcamento de acoes do scan (budget guard).

O gateway de LLM ja limita tokens e turnos (ver ``anubis.llm.gateway`` e
``LLMSettings``). Este guard cobre o outro eixo: o numero de acoes caras no
sandbox (comandos de shell) por scan, para um scan descontrolado nao gastar
tempo/infra sem teto. E thread-safe porque os workers o compartilham.

``command_budget`` em zero significa "sem teto" (o guard so contabiliza).
"""

from __future__ import annotations

import threading
from dataclasses import dataclass, field


@dataclass
class ScanBudget:
    """Contabiliza e limita acoes de sandbox por scan."""

    command_budget: int = 0
    _commands_used: int = field(default=0, repr=False)
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False, compare=False)

    def charge_command(self) -> bool:
        """Cobra uma acao. Devolve ``False`` se o orcamento ja estava esgotado."""
        with self._lock:
            if self.command_budget and self._commands_used >= self.command_budget:
                return False
            self._commands_used += 1
            return True

    @property
    def commands_used(self) -> int:
        with self._lock:
            return self._commands_used

    @property
    def exceeded(self) -> bool:
        with self._lock:
            return bool(self.command_budget) and self._commands_used >= self.command_budget
