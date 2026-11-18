"""Camada ⑥ - approval gate (regras de comando + decisor).

Decide se um comando sensivel pode rodar no sandbox. O gate avalia o comando
contra uma :class:`Policy` ordenada de regras; a primeira regra que casa decide.
Cada regra tem um tipo de casamento (substring, regex ou prefixo de argv), uma
acao (``allow`` | ``deny`` | ``confirm``) e o decisor que a emitiu (``system``
para as regras embutidas de seguranca, ``rule`` para as de politica, ``human`` /
``model`` para decisores externos ligados nas fases seguintes).

A politica padrao (:func:`default_policy`) nega um conjunto minimo de comandos
obviamente destrutivos (nao e fronteira de seguranca - o sandbox e) e permite o
resto. O host liga regras extras via config na fase de produto.
"""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass, field
from enum import StrEnum


class Decision(StrEnum):
    ALLOW = "allow"
    DENY = "deny"
    CONFIRM = "confirm"  # exige aprovacao humana antes de rodar


class Decider(StrEnum):
    RULE = "rule"
    HUMAN = "human"
    MODEL = "model"
    SYSTEM = "system"


class MatchType(StrEnum):
    SUBSTRING = "substring"  # o padrao aparece em qualquer lugar do comando
    REGEX = "regex"          # regex casa no comando
    ARGV_PREFIX = "argv_prefix"  # os primeiros tokens do argv batem exatamente


@dataclass(frozen=True)
class Rule:
    """Uma regra do approval gate."""

    match_type: MatchType
    pattern: str
    decision: Decision
    decider: Decider = Decider.RULE
    reason: str = ""

    def matches(self, command: str, argv: list[str]) -> bool:
        if self.match_type is MatchType.SUBSTRING:
            return self.pattern in command
        if self.match_type is MatchType.REGEX:
            return re.search(self.pattern, command) is not None
        # ARGV_PREFIX: compara token a token o prefixo.
        wanted = shlex.split(self.pattern)
        return len(argv) >= len(wanted) and argv[: len(wanted)] == wanted


@dataclass
class ApprovalResult:
    decision: Decision
    decider: Decider
    reason: str = ""

    @property
    def allowed(self) -> bool:
        return self.decision is Decision.ALLOW


@dataclass
class Policy:
    """Conjunto ordenado de regras + decisao padrao."""

    rules: list[Rule] = field(default_factory=list)
    default_decision: Decision = Decision.ALLOW
    default_decider: Decider = Decider.RULE

    def evaluate(self, command: str) -> ApprovalResult:
        text = command.strip()
        if not text:
            return ApprovalResult(Decision.DENY, Decider.RULE, "comando vazio")
        try:
            argv = shlex.split(text)
        except ValueError:
            argv = text.split()
        for rule in self.rules:
            if rule.matches(text, argv):
                reason = rule.reason or f"regra {rule.match_type.value}: {rule.pattern}"
                return ApprovalResult(rule.decision, rule.decider, reason)
        return ApprovalResult(self.default_decision, self.default_decider, "sem regra aplicavel")


#: Regras de seguranca embutidas (decisor ``system``): negam destruicao obvia do
#: host/sandbox. Nao sao fronteira de seguranca - apenas evitam acidentes.
SYSTEM_DENY_RULES: tuple[Rule, ...] = (
    Rule(MatchType.REGEX, r"\brm\s+-rf?\s+/(?:\s|$)", Decision.DENY, Decider.SYSTEM,
         "rm -rf / bloqueado"),
    Rule(MatchType.REGEX, r"\bmkfs\b", Decision.DENY, Decider.SYSTEM,
         "formatacao de filesystem bloqueada"),
    Rule(MatchType.REGEX, r"\bdd\b.*\bof=/dev/", Decision.DENY, Decider.SYSTEM,
         "escrita em dispositivo de bloco bloqueada"),
    Rule(MatchType.REGEX, r":\(\)\s*\{\s*:\|:&\s*\}\s*;:", Decision.DENY, Decider.SYSTEM,
         "fork bomb bloqueada"),
    Rule(MatchType.REGEX, r">\s*/dev/sd[a-z]", Decision.DENY, Decider.SYSTEM,
         "escrita em disco cru bloqueada"),
)


def default_policy() -> Policy:
    """Politica padrao: regras de seguranca do sistema + allow por padrao."""
    return Policy(rules=list(SYSTEM_DENY_RULES))


_DEFAULT = default_policy()


def check(command: str, policy: Policy | None = None) -> ApprovalResult:
    """Avalia ``command`` contra ``policy`` (ou a politica padrao)."""
    return (policy or _DEFAULT).evaluate(command)
