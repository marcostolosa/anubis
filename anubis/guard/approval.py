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

import os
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


#: Regras de CONFIRMACAO embutidas (decisor ``system``): acoes de alto impacto
#: (exploracao ativa, brute-force, shell reverso, privesc ativo, exfiltracao) exigem
#: pausa e aprovacao humana ANTES de rodar. O shell trata CONFIRM pausando e
#: aguardando o operador; sem canal com o operador, FALHA FECHADO (nao auto-aprova).
#: Deterministico por argv/regex - nao depende do modelo "lembrar" de pedir.
CONFIRM_RULES: tuple[Rule, ...] = (
    # Brute-force de credenciais.
    Rule(MatchType.ARGV_PREFIX, "hydra", Decision.CONFIRM, Decider.SYSTEM,
         "brute-force (hydra) exige aprovacao do operador"),
    Rule(MatchType.ARGV_PREFIX, "medusa", Decision.CONFIRM, Decider.SYSTEM,
         "brute-force (medusa) exige aprovacao do operador"),
    Rule(MatchType.ARGV_PREFIX, "ncrack", Decision.CONFIRM, Decider.SYSTEM,
         "brute-force (ncrack) exige aprovacao do operador"),
    Rule(MatchType.ARGV_PREFIX, "patator", Decision.CONFIRM, Decider.SYSTEM,
         "brute-force (patator) exige aprovacao do operador"),
    # Frameworks de exploracao ativa.
    Rule(MatchType.ARGV_PREFIX, "msfconsole", Decision.CONFIRM, Decider.SYSTEM,
         "metasploit exige aprovacao do operador"),
    Rule(MatchType.ARGV_PREFIX, "msfvenom", Decision.CONFIRM, Decider.SYSTEM,
         "geracao de payload (msfvenom) exige aprovacao do operador"),
    Rule(MatchType.REGEX, r"\bsqlmap\b.*--(os-shell|os-pwn|os-cmd|file-write|sql-shell)",
         Decision.CONFIRM, Decider.SYSTEM, "sqlmap com execucao/escrita exige aprovacao"),
    # Privesc ativo (familia Potato).
    Rule(MatchType.REGEX, r"(?i)\b(printspoofer|godpotato|juicypotatong?|roguepotato)\b",
         Decision.CONFIRM, Decider.SYSTEM, "privesc ativo (Potato) exige aprovacao"),
    # Shell reverso.
    Rule(MatchType.REGEX, r"\bnc\b[^|&;]*\s-e\b", Decision.CONFIRM, Decider.SYSTEM,
         "reverse shell (nc -e) exige aprovacao"),
    # Reverse shell REAL via /dev/tcp: redireciona a E/S de um shell para o socket
    # (">& /dev/tcp", "/dev/tcp/h/p 0>&1", "bash -i ... /dev/tcp"). NAO casa uma simples
    # checagem de porta (echo > /dev/tcp/h/p, cat < /dev/tcp/h/p, exec 3<>/dev/tcp), que
    # e recon de conectividade legitimo no alvo in-scope.
    Rule(MatchType.REGEX,
         r">&\s*/dev/(tcp|udp)/|/dev/(tcp|udp)/\S+\s+\d*>&\d|(bash|sh)\s+-[a-z]*i\b[^|;]*/dev/(tcp|udp)/",
         Decision.CONFIRM, Decider.SYSTEM,
         "reverse shell (/dev/tcp) exige aprovacao"),
    Rule(MatchType.REGEX, r"\bbash\b\s+-[a-z]*i", Decision.CONFIRM, Decider.SYSTEM,
         "shell interativo/reverso exige aprovacao"),
    # Exfiltracao (upload de arquivo).
    Rule(MatchType.REGEX, r"\bcurl\b[^|&;]*(--upload-file|\s-T\s|\s-F\s)",
         Decision.CONFIRM, Decider.SYSTEM, "upload/exfil via curl exige aprovacao"),
)


def _strict_enabled() -> bool:
    val = os.environ.get("ANUBIS_STRICT_APPROVAL", "").strip().lower()
    return val in {"1", "true", "yes", "on"}


def default_policy(strict: bool | None = None) -> Policy:
    """Politica padrao.

    SEMPRE nega destruicao obvia do host/sandbox (SYSTEM_DENY_RULES) - isso nunca sai.

    O gate de APROVACAO humana (CONFIRM_RULES: reverse shell, brute-force, metasploit,
    privesc ativo, exfil) so entra no modo ESTRITO - o default e PERMISSIVO: num
    engajamento autorizado, essas acoes SAO o trabalho do pentester e pausar em cada
    uma trava o scan. Ligue o modo estrito com ``ANUBIS_STRICT_APPROVAL=1`` quando
    quiser apertar; ``strict`` sobrescreve o env (usado nos testes).
    """
    if strict is None:
        strict = _strict_enabled()
    rules = list(SYSTEM_DENY_RULES)
    if strict:
        rules += list(CONFIRM_RULES)
    return Policy(rules=rules)


_DEFAULT = default_policy()


def check(command: str, policy: Policy | None = None) -> ApprovalResult:
    """Avalia ``command`` contra ``policy`` (ou a politica padrao)."""
    return (policy or _DEFAULT).evaluate(command)
