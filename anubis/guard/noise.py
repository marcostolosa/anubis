"""Camada ⑥ - controle de ruido (anti-repeticao / anti-flooding).

Um agente em loop tende a repetir o mesmo comando ou a disparar varredura demais.
O :class:`NoiseGuard` barra isso: nega um comando identico apos ``max_repeats``
execucoes e corta o total de comandos em ``max_commands``. E thread-safe porque
os workers do Graph of Agents compartilham o mesmo guard.

Os limites em zero significam "sem limite" (o guard so contabiliza).
"""

from __future__ import annotations

import re
import threading
from dataclasses import dataclass, field


@dataclass
class NoiseVerdict:
    allowed: bool
    reason: str = ""


def _normalize(command: str) -> str:
    """Colapsa espacos para que repeticoes triviais contem como o mesmo comando."""
    return " ".join(command.split())


_DIGITS_RE = re.compile(r"\d+")


def _shape(command: str) -> str:
    """Forma do comando com os numeros mascarados.

    Pega o loop que evade o contador de repeticao exata variando so um numero
    (``?a=1`` -> ``?a=2``, ``--offset 10`` -> ``--offset 20``): todos colapsam na
    mesma forma. O teto de forma e bem mais alto que o de repeticao exata para nao
    estrangular enumeracao legitima (varrer uma dezena de hosts/portas distintos).
    """
    return _DIGITS_RE.sub("N", _normalize(command))


@dataclass
class NoiseGuard:
    """Limita repeticao de comandos e volume total por scan."""

    max_repeats: int = 3
    max_commands: int = 0
    #: Teto de comandos com a MESMA forma (numeros mascarados). 0 = sem limite.
    #: Detecta ciclo que varia so um numero para driblar ``max_repeats``.
    max_near_repeats: int = 25
    _counts: dict[str, int] = field(default_factory=dict, repr=False)
    _shapes: dict[str, int] = field(default_factory=dict, repr=False)
    _total: int = field(default=0, repr=False)
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False, compare=False)

    def check(self, command: str) -> NoiseVerdict:
        """Contabiliza ``command`` e diz se ele pode rodar."""
        key = _normalize(command)
        shape = _shape(command)
        with self._lock:
            if self.max_commands and self._total >= self.max_commands:
                return NoiseVerdict(False, f"orcamento de comandos esgotado ({self.max_commands})")
            seen = self._counts.get(key, 0)
            if self.max_repeats and seen >= self.max_repeats:
                return NoiseVerdict(
                    False, f"comando repetido demais ({seen}x >= {self.max_repeats})"
                )
            shaped = self._shapes.get(shape, 0)
            if self.max_near_repeats and shaped >= self.max_near_repeats:
                return NoiseVerdict(
                    False,
                    f"ciclo detectado: mesma forma de comando {shaped}x "
                    f">= {self.max_near_repeats} (so o numero muda)",
                )
            self._counts[key] = seen + 1
            self._shapes[shape] = shaped + 1
            self._total += 1
            return NoiseVerdict(True)

    @property
    def total(self) -> int:
        with self._lock:
            return self._total
