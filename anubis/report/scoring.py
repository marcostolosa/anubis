"""Camada ⑦ - scoring CVSS dos findings.

Usa a lib ``cvss`` (dependencia do nucleo) para derivar o base score de um vetor
CVSS v3.x e para mapear score em :class:`~anubis.graph.models.Severity`. O mapa
de faixas segue a especificacao CVSS v3 (none/low/medium/high/critical).
"""

from __future__ import annotations

from anubis.graph.models import Severity

#: Ordem de severidade (maior = mais grave) para ordenar relatorios.
_RANK: dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


def severity_rank(severity: Severity) -> int:
    """Peso da severidade (para ordenacao decrescente)."""
    return _RANK[severity]


def severity_from_score(score: float) -> Severity:
    """Mapeia um base score CVSS v3 (0.0-10.0) em :class:`Severity`."""
    if score <= 0.0:
        return Severity.INFO
    if score < 4.0:
        return Severity.LOW
    if score < 7.0:
        return Severity.MEDIUM
    if score < 9.0:
        return Severity.HIGH
    return Severity.CRITICAL


def score_from_vector(vector: str) -> float | None:
    """Base score de um vetor CVSS v3.x; ``None`` se o vetor for invalido."""
    text = vector.strip()
    if not text:
        return None
    try:
        from cvss import CVSS3
    except ImportError:  # pragma: no cover - cvss e dependencia do nucleo
        return None
    try:
        return float(CVSS3(text).base_score)
    except Exception:  # noqa: BLE001 - vetor malformado nao derruba o relatorio
        return None
