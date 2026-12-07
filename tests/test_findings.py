"""Testes de confianca/proveniencia de findings (C-002).

build_finding so promove a VERIFIED quando ha uma PROVA concreta (PoC/reproducao);
evidencia vinculada reforca mas NAO e obrigatoria (prova via shell nao gera
evidence_id de proxy HTTP). Sem PoC o achado fica UNVERIFIED (hipotese), e o
auto-reporte do modelo (status=verified) nunca promove sozinho.
"""

from __future__ import annotations

from anubis.graph.models import VerificationStatus, build_finding


def test_finding_sem_poc_e_hipotese() -> None:
    # Sem PoC/reproducao -> hipotese, mesmo com evidencia vinculada.
    f = build_finding({"title": "X", "severity": "high", "evidence_ids": ["flow-1"]})
    assert f.status is VerificationStatus.UNVERIFIED
    f2 = build_finding({"title": "Y", "severity": "high"})
    assert f2.status is VerificationStatus.UNVERIFIED  # sem nada


def test_finding_com_poc_e_verified_mesmo_sem_evidence_id() -> None:
    # Prova via shell (privesc/RCE) nao gera evidence_id de proxy HTTP: o PoC basta.
    f = build_finding({"title": "privesc", "severity": "critical", "poc": "id -> uid=0(root)"})
    assert f.status is VerificationStatus.VERIFIED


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


def test_autoreporte_sem_poc_nao_promove() -> None:
    # o modelo AFIRMA verified, mas sem PoC/reproducao -> continua hipotese
    f = build_finding({"title": "RCE", "severity": "critical", "status": "verified"})
    assert f.status is VerificationStatus.UNVERIFIED


def test_evidence_ids_aceita_string_unica() -> None:
    f = build_finding({"title": "T", "severity": "low", "evidence_ids": "flow-9", "poc": "x"})
    assert f.evidence_ids == ["flow-9"]
    assert f.status is VerificationStatus.VERIFIED


def test_campos_completos_do_relatorio() -> None:
    f = build_finding(
        {
            "title": "XXE",
            "severity": "critical",
            "custom_id": "C01",
            "cwe": "611",
            "cve": "CVE-2024-1234",
            "cvss": 9.1,
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            "affected_components": "https://api.alvo/ingest",
            "description": "parser lxml resolve entidades externas",
            "impact": "leitura arbitraria de arquivos",
            "poc": "POST /ingest com <!ENTITY ...>",
            "evidence": "```\nroot:x:0:0\n```",
            "recommendation": "desabilitar DTD/entidades externas",
            "references": "OWASP XXE: https://owasp.org/xxe",
        }
    )
    assert f.custom_id == "C01"
    assert f.cwe == "CWE-611"
    assert f.cve == ["CVE-2024-1234"]
    assert f.impact == "leitura arbitraria de arquivos"
    assert f.evidence.startswith("```")
    assert f.affected_components == ["https://api.alvo/ingest"]
    assert f.status is VerificationStatus.VERIFIED


def test_normalize_cwe() -> None:
    assert build_finding({"title": "a", "severity": "low", "cwe": "89"}).cwe == "CWE-89"
    assert build_finding({"title": "a", "severity": "low", "cwe": "CWE-79"}).cwe == "CWE-79"
    assert build_finding({"title": "a", "severity": "low", "cwe": ""}).cwe is None
    assert build_finding({"title": "a", "severity": "low"}).cwe is None
