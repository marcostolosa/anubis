"""Testes do cliente SysReptor: paginacao + parsing de designs e templates."""

from __future__ import annotations

import httpx
import pytest

from anubis.report import sysreptor_client as sc

BASE = "http://sysreptor.local"


def _mock_httpx(monkeypatch: pytest.MonkeyPatch, handler: object) -> None:
    """Faz ``httpx.Client`` usar um ``MockTransport`` com ``handler``."""
    real_client = httpx.Client

    def fake_client(*args: object, **kwargs: object) -> httpx.Client:
        kwargs["transport"] = httpx.MockTransport(handler)  # type: ignore[assignment]
        return real_client(*args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(sc.httpx, "Client", fake_client)


def test_list_designs_segue_paginacao_e_ordena(monkeypatch: pytest.MonkeyPatch) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["Authorization"] == "Bearer tok"
        url = str(request.url)
        if url == f"{BASE}/api/v1/projecttypes/":
            return httpx.Response(
                200,
                json={
                    "next": f"{BASE}/api/v1/projecttypes/?page=2",
                    "results": [{"id": "d1", "name": "Beta", "scope": "global"}],
                },
            )
        if url == f"{BASE}/api/v1/projecttypes/?page=2":
            return httpx.Response(
                200,
                json={"next": None, "results": [{"id": "d2", "name": "alpha", "scope": "private"}]},
            )
        return httpx.Response(404, json={})

    _mock_httpx(monkeypatch, handler)
    designs = sc.SysReptorClient(BASE, "tok", "").list_designs()
    # Junta as duas paginas e ordena por nome (case-insensitive): alpha, Beta.
    assert [d["id"] for d in designs] == ["d2", "d1"]
    assert designs[0]["scope"] == "private"


def test_list_templates_titulo_da_traducao_principal(monkeypatch: pytest.MonkeyPatch) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "next": None,
                "results": [
                    {
                        "id": "t1",
                        "tags": ["web", "xss"],
                        "translations": [
                            {"is_main": False, "data": {"title": "FR"}},
                            {"is_main": True, "data": {"title": "SQL Injection"}},
                        ],
                    },
                    {"id": "t2", "translations": [{"is_main": True, "data": {"title": "XSS"}}]},
                ],
            },
        )

    _mock_httpx(monkeypatch, handler)
    templates = sc.SysReptorClient(BASE, "tok", "").list_templates()
    # Pega a traducao is_main (nao a translations[0]) e ordena por titulo.
    assert [t["name"] for t in templates] == ["SQL Injection", "XSS"]
    assert templates[0]["tags"] == "web, xss"


def test_erro_http_vira_sysreptor_error(monkeypatch: pytest.MonkeyPatch) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, text="Invalid token.")

    _mock_httpx(monkeypatch, handler)
    with pytest.raises(sc.SysReptorError, match="401"):
        sc.SysReptorClient(BASE, "ruim", "").list_designs()


def test_push_com_template_usa_fromtemplate_com_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    from anubis.graph.models import Finding, Severity

    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        calls.append(f"{request.method} {path}")
        if path == "/api/v1/pentestprojects/":
            return httpx.Response(201, json={"id": "p1"})
        if path == "/api/v1/pentestprojects/p1/findings/" and request.method == "GET":
            # Projeto recem-criado: sem findings ainda (dedupe le isto).
            return httpx.Response(200, json={"results": [], "next": None})
        if path == "/api/v1/pentestprojects/p1/findings/fromtemplate/":
            return httpx.Response(201, json={"id": "f1"})
        if path == "/api/v1/pentestprojects/p1/findings/f1/":
            return httpx.Response(200, json={"id": "f1"})
        return httpx.Response(404, json={})

    _mock_httpx(monkeypatch, handler)
    finding = Finding(id="F-1", title="t", severity=Severity.HIGH)
    url = sc.SysReptorClient(BASE, "tok", "design-x", "tmpl-x").push("proj", [finding])
    assert url == f"{BASE}/projects/p1/"
    assert "POST /api/v1/pentestprojects/p1/findings/fromtemplate/" in calls
    assert "PATCH /api/v1/pentestprojects/p1/findings/f1/" in calls


def test_push_findings_dedupe_pula_existentes(monkeypatch: pytest.MonkeyPatch) -> None:
    """Reenvio ao mesmo projeto nao duplica: findings com external_id ja la sao pulados."""
    from anubis.graph.models import Finding, Severity

    posted: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/api/v1/pentestprojects/p1/findings/" and request.method == "GET":
            return httpx.Response(
                200, json={"next": None, "results": [{"id": "x", "data": {"external_id": "F-1"}}]}
            )
        if path == "/api/v1/pentestprojects/p1/findings/" and request.method == "POST":
            posted.append(str(request.url))
            return httpx.Response(201, json={"id": "new"})
        return httpx.Response(404, json={})

    _mock_httpx(monkeypatch, handler)
    client = sc.SysReptorClient(BASE, "tok", "design-x")  # sem template -> POST direto
    findings = [
        Finding(id="F-1", title="ja enviado", severity=Severity.LOW),
        Finding(id="F-2", title="novo", severity=Severity.HIGH),
    ]
    sent = client.push_findings("p1", findings)
    assert sent == 1  # so o F-2 e criado; o F-1 ja existia
    assert len(posted) == 1


def test_finding_data_mapeia_campos_do_design() -> None:
    """Export mapeia todos os campos para os IDs do design (recurso afetado, cwe, etc)."""
    from anubis.graph.models import Finding, Severity

    f = Finding(
        id="F-9",
        title="XXE",
        severity=Severity.CRITICAL,
        custom_id="C01",
        cwe="CWE-611",
        cve=["CVE-2024-1"],
        cvss=9.1,
        cvss_vector="CVSS:3.1/AV:N",
        owasp="A05:2021",
        affected_components=["https://api/ingest"],
        description="desc",
        impact="impacto",
        poc="passos",
        evidence="```log```",
        recommendation="corrigir",
        references=["Ref: https://x"],
    )
    d = sc._finding_data(f)
    assert d["external_id"] == "F-9"
    assert d["custom_id"] == "C01"
    assert d["cwe"] == "CWE-611"
    assert d["cve"] == ["CVE-2024-1"]
    assert d["cvss_score"] == 9.1
    assert d["cvss"] == "CVSS:3.1/AV:N"
    assert d["affected_components"] == ["https://api/ingest"]
    assert d["impact"] == "impacto"
    assert d["reproduction_steps"] == "passos"
    assert d["evidence"] == "```log```"
    assert d["recommendation"] == "corrigir"
    assert "OWASP: A05:2021" in d["references"]


def test_finding_data_preenche_obrigatorios_vazios() -> None:
    """Campos obrigatorios do design (recurso/descricao/recomendacao) nunca vao vazios."""
    from anubis.graph.models import Finding, Severity

    d = sc._finding_data(Finding(id="F-1", title="x", severity=Severity.LOW))
    assert d["affected_components"]
    assert d["description"]
    assert d["recommendation"]
    assert "custom_id" not in d


def test_project_name_usa_engajamento_e_cliente() -> None:
    from anubis.portal.models import Engagement, RoE, ScanRun
    from anubis.portal.service import _sysreptor_project_name

    eng = Engagement(
        name="Q4 Web App", roe=RoE(client="ACME Corp"), created_by="u1"
    )
    scan = ScanRun(engagement_id=eng.id, target="10.0.0.1", created_by="u1")
    assert _sysreptor_project_name(eng, scan) == "Q4 Web App - ACME Corp (10.0.0.1)"
    # Sem cliente: so engajamento + alvo.
    eng2 = Engagement(name="Interno", roe=RoE(), created_by="u1")
    assert _sysreptor_project_name(eng2, scan) == "Interno (10.0.0.1)"
    # Engajamento ausente: fallback antigo.
    assert _sysreptor_project_name(None, scan) == f"ANUBIS - 10.0.0.1 ({scan.id})"
