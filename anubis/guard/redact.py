"""Redacao de segredos conhecidos antes de persistir (S-006).

Mascara chaves de API, tokens Bearer, chaves da AWS e atribuicoes do tipo
``password=...`` / ``token: ...`` no texto que vai para o transcript e a evidencia,
para que uma credencial colhida do alvo (ou uma key do operador que vaze num log de
ferramenta) nao fique em claro em disco. Conservador: so padroes de alto risco, para
nao corromper findings/PoCs legitimos.
"""

from __future__ import annotations

import re
from typing import Any

MASK = "[REDACTED]"

#: (regex, substituicao). A substituicao preserva o rotulo e mascara so o valor.
_RULES: list[tuple[re.Pattern[str], str]] = [
    # Chaves estilo OpenAI/Anthropic (sk-..., sk-ant-...) e GitHub (ghp_/gho_...).
    (re.compile(r"\b(?:sk|sk-ant|ghp|gho|ghu|ghs|ghr)[-_][A-Za-z0-9_\-]{16,}\b"), MASK),
    # AWS access key id e secret access key.
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), MASK),
    (re.compile(r"(?i)(aws_secret_access_key\s*[:=]\s*)[A-Za-z0-9/+]{30,}"), r"\1" + MASK),
    # Header Authorization / token Bearer.
    (re.compile(r"(?i)(authorization\s*:\s*bearer\s+)[A-Za-z0-9._\-]{16,}"), r"\1" + MASK),
    (re.compile(r"(?i)(\bbearer\s+)[A-Za-z0-9._\-]{20,}"), r"\1" + MASK),
    # Atribuicao password/secret/token/api_key = valor (>= 6 chars nao triviais).
    (
        re.compile(
            r"(?i)(\b(?:password|passwd|pwd|secret|token|api[_-]?key)\b\s*[:=]\s*)"
            r"['\"]?([^\s'\"]{6,})"
        ),
        r"\1" + MASK,
    ),
]


def redact_secrets(text: str) -> str:
    """Mascara segredos conhecidos em ``text``."""
    for rx, repl in _RULES:
        text = rx.sub(repl, text)
    return text


def redact_value(value: Any) -> Any:
    """Aplica a redacao recursivamente em strings dentro de dicts/listas."""
    if isinstance(value, str):
        return redact_secrets(value)
    if isinstance(value, dict):
        return {k: redact_value(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact_value(v) for v in value]
    return value
