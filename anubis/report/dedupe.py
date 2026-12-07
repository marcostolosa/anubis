"""Dedupe de findings por ASSINATURA normalizada do titulo.

Problema que resolve: durante um run, varios agentes (ou o mesmo agente em turnos
diferentes) reportam o MESMO achado, cada vez com um id novo e o titulo re-escrito
(com/sem acento, aspas, pontuacao). O grafo deduplica so por id, entao essas
quase-duplicatas se acumulam e poluem a view do portal e o export ao SysReptor.

Este helper colapsa as duplicatas no ponto de CONSUMO (recall, view do portal,
export), sem mexer na gravacao do grafo - zero risco de referencia quebrada. A
assinatura normaliza o titulo (tira acento/caixa/pontuacao e colapsa espaco), que
casa variacoes mecanicas do mesmo texto sem fundir achados de titulo diferente. De
cada grupo, mantem o representante de MAIOR severidade e, no empate, o mais completo
(mais conteudo tecnico), preservando a ordem de primeira aparicao.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterable

from anubis.graph.models import Finding, Severity

_SEVERITY_RANK: dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


def finding_signature(finding: Finding) -> str:
    """Assinatura do finding: titulo sem acento/caixa/pontuacao, espaco colapsado.

    Sem titulo util, cai para o id (nao agrupa nada: a duvida nunca funde achados).
    """
    raw = finding.title or ""
    ascii_ = unicodedata.normalize("NFKD", raw).encode("ascii", "ignore").decode()
    sig = re.sub(r"[^a-z0-9]+", " ", ascii_.lower()).strip()
    return sig or f"__id__:{finding.id}"


def _completeness(finding: Finding) -> int:
    """Quao completa e a copia: mais texto tecnico e mais metadados = melhor representante."""
    text = sum(
        len(part)
        for part in (
            finding.description,
            finding.recommendation,
            finding.impact,
            finding.poc,
            finding.evidence,
        )
        if isinstance(part, str)
    )
    meta = sum(
        1
        for part in (finding.cwe, finding.cvss, finding.cvss_vector, finding.custom_id)
        if part
    )
    meta += len(finding.cve) + len(finding.references) + len(finding.affected_components)
    return text + meta * 40


def _better(candidate: Finding, current: Finding) -> bool:
    """candidate substitui current como representante? Maior severidade, empate -> mais completo."""
    cand_sev = _SEVERITY_RANK.get(candidate.severity, 0)
    cur_sev = _SEVERITY_RANK.get(current.severity, 0)
    if cand_sev != cur_sev:
        return cand_sev > cur_sev
    return _completeness(candidate) > _completeness(current)


def dedupe_findings(findings: Iterable[Finding]) -> list[Finding]:
    """Colapsa quase-duplicatas por assinatura de titulo, preservando a ordem.

    Mantem um unico representante por achado (o de maior severidade / mais completo).
    Idempotente: aplicar de novo numa lista ja limpa nao muda nada.
    """
    best: dict[str, Finding] = {}
    order: list[str] = []
    for finding in findings:
        sig = finding_signature(finding)
        current = best.get(sig)
        if current is None:
            best[sig] = finding
            order.append(sig)
        elif _better(finding, current):
            best[sig] = finding
    return [best[sig] for sig in order]
