"""Camada ⑥ - approval gate (placeholder da fase 1).

Decide se um comando sensível pode rodar. A versão completa (regras
string/regex/argv-prefix, decisor human/rule/model/system) entra na fase 4; por
ora aplicamos uma negação mínima de padrões obviamente destrutivos para evitar
que o agente danifique o host/sandbox por acidente.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import StrEnum

#: Padrões bloqueados por padrão (best-effort, não é fronteira de segurança).
_DENY_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\brm\s+-rf?\s+/(?:\s|$)"),      # rm -rf /
    re.compile(r"\bmkfs\b"),                      # formatar filesystem
    re.compile(r"\bdd\b.*\bof=/dev/"),            # sobrescrever dispositivo
    re.compile(r":\(\)\s*\{\s*:\|:&\s*\}\s*;:"),  # fork bomb
    re.compile(r">\s*/dev/sd[a-z]"),              # escrever em disco cru
)


class Decision(StrEnum):
    ALLOW = "allow"
    DENY = "deny"


class Decider(StrEnum):
    RULE = "rule"
    HUMAN = "human"
    MODEL = "model"
    SYSTEM = "system"


@dataclass
class ApprovalResult:
    decision: Decision
    decider: Decider
    reason: str = ""

    @property
    def allowed(self) -> bool:
        return self.decision is Decision.ALLOW


def check(command: str) -> ApprovalResult:
    """Avalia ``command`` contra as regras mínimas da fase 1."""
    text = command.strip()
    if not text:
        return ApprovalResult(Decision.DENY, Decider.RULE, "comando vazio")
    for pattern in _DENY_PATTERNS:
        if pattern.search(text):
            return ApprovalResult(
                Decision.DENY, Decider.RULE, f"padrão destrutivo bloqueado: {pattern.pattern}"
            )
    return ApprovalResult(Decision.ALLOW, Decider.RULE, "sem padrão sensível")
