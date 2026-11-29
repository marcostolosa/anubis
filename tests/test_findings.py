"""Testes de confianca/proveniencia de findings (C-002).

build_finding so promove a VERIFIED com evidencia vinculada + PoC, preserva a
proveniencia (alvo, referencias, vetor CVSS, evidence_ids) e nunca promove uma
hipotese a achado confirmado so pelo auto-reporte do modelo.
"""

from __future__ import annotations

from anubis.graph.models import VerificationStatus, build_finding


def test_finding_sem_evidencia_e_hipotese() -> None:
    f = build_finding({"title": "SQLi", "severity": "high", "poc": "' OR 1=1--"})
    assert f.status is VerificationStatus.UNVERIFIED  # sem evidence_ids
    f2 = build_finding({"title": "X", "severity": "high", "evidence_ids": ["flow-1"]})
    assert f2.status is VerificationStatus.UNVERIFIED  # sem PoC


def test_finding_com_evidencia_e_poc_e_verified() -> None:
    f = build_finding(
        {"title": "SQLi", "severity": "critical", "evidence_ids": ["flow-7"], "poc": "' OR 1=1--"}
    )
    assert f.status is VerificationStatus.VERIFIED
    assert f.evidence_ids == ["flow-7"]


def test_build_finding_preserva_proveniencia() -> None:
    f = build_finding(
        {
            "title": "IDOR",
            "severity": "high",
            "affected_components": ["/api/users/1"],
            "references": ["https://owasp.org/idor"],
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
            "evidence_ids": ["flow-2"],
            "poc": "GET /api/users/2",
        }
    )
    assert f.affected_components == ["/api/users/1"]
    assert f.references == ["https://owasp.org/idor"]
    assert f.cvss_vector.startswith("CVSS:3.1")
    assert f.status is VerificationStatus.VERIFIED


def test_autoreporte_nao_promove_sem_evidencia() -> None:
    # o modelo AFIRMA verified, mas nao anexa evidencia -> continua hipotese
    f = build_finding({"title": "RCE", "severity": "critical", "status": "verified", "poc": "id"})
    assert f.status is VerificationStatus.UNVERIFIED


def test_evidence_aceita_string_unica() -> None:
    f = build_finding(
        {"title": "T", "severity": "low", "evidence": "flow-9", "poc": "x"}
    )
    assert f.evidence_ids == ["flow-9"]
    assert f.status is VerificationStatus.VERIFIED
