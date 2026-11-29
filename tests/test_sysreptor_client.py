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
