"""Testes da API do Portal do Consultor.

Mocka o motor (``execute_scan``) e roda os scans num executor sincrono, de modo
que cada disparo completa dentro da propria requisicao. Cobre auth, criacao de
engajamento com RoE, disparo de scan, grafo ao vivo, findings e relatorio.
"""

from __future__ import annotations

import secrets
from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from anubis.config.settings import Settings
from anubis.core.runner import EXIT_FINDINGS, ScanRequest, ScanResult
from anubis.graph.models import Finding, Severity
from anubis.graph.store import GraphStore
from anubis.portal.app import create_app
from anubis.portal.config import PortalSettings
from anubis.portal.service import InlineExecutor, ScanService
from anubis.portal.store import PortalStore

_VALID_ROE = {
    "client": "ACME Corp",
    "in_scope": ["*.example.com", "example.com"],
    "out_of_scope": ["admin.example.com"],
    "window": "2020-01-01..2099-12-31",
    "timezone": "UTC",
    "authorized_by": "CISO ACME",
}


def _fake_runner(request: ScanRequest, settings: Settings) -> ScanResult:
    """Motor mockado: escreve um dual-graph e devolve um finding provado."""
    finding = Finding(
        id="F-abc123",
        title="SQLi no login",
        severity=Severity.HIGH,
        cvss=8.1,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        affected_components=["https://app.example.com/login"],
        evidence_ids=["flow-42"],
        references=["https://owasp.org/sqli"],
    )
    store = GraphStore.create(settings.runs_dir, "run-test", target=request.target)
    store.add_asset("endpoint", request.target, attributes={"seed": "target"})
    tarefa = store.add_tarefa("exploit", "provar SQLi", target=request.target)
    store.add_finding(finding)
    store.record_attempt("exploit-1", tarefa_id=tarefa.id, finding_ids=[finding.id])
    store.save()
    return ScanResult(exit_code=EXIT_FINDINGS, findings=[finding], turns=4)


@pytest.fixture
def client(tmp_path: Path) -> Iterator[TestClient]:
    settings = PortalSettings(
        data_dir=tmp_path / "portal",
        secret_key="test-secret-key-fixed",  # noqa: S106 - chave de teste
        session_max_age=3600,
    )
    store = PortalStore(settings.data_dir / "portal.json")
    base = Settings(runs_dir=tmp_path / "runs")
    service = ScanService(
        store,
        settings,
        runner=_fake_runner,
        executor=InlineExecutor(),
        base_settings=base,
    )
    app = create_app(settings=settings, store=store, service=service)
    with TestClient(app) as test_client:
        yield test_client


#: Senha de teste gerada em runtime (evita credencial hardcoded no repositorio).
_TEST_PASSWORD = secrets.token_hex(16)


def _bootstrap(client: TestClient) -> str:
    resp = client.post(
        "/api/auth/register",
        json={"username": "marcos", "password": _TEST_PASSWORD},
    )
    assert resp.status_code == 201, resp.text
    login = client.post(
        "/api/auth/login", json={"username": "marcos", "password": _TEST_PASSWORD}
    )
    assert login.status_code == 200, login.text
    token: str = login.json()["token"]
    return token


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def test_health(client: TestClient) -> None:
    resp = client.get("/api/health")
    assert resp.status_code == 200
    assert resp.json()["status"] == "ok"


def test_bootstrap_then_closed(client: TestClient) -> None:
    _bootstrap(client)
    # segundo registro publico e barrado (so o primeiro faz bootstrap)
    resp = client.post("/api/auth/register", json={"username": "intruso", "password": "password12"})
    assert resp.status_code == 403


def test_login_rejects_bad_password(client: TestClient) -> None:
    _bootstrap(client)
    resp = client.post("/api/auth/login", json={"username": "marcos", "password": "wrong"})
    assert resp.status_code == 401


def test_requires_auth(client: TestClient) -> None:
    assert client.get("/api/engagements").status_code == 401


def test_me(client: TestClient) -> None:
    token = _bootstrap(client)
    resp = client.get("/api/auth/me", headers=_auth(token))
    assert resp.status_code == 200
    body = resp.json()
    assert body["username"] == "marcos"
    assert body["role"] == "admin"


def test_create_engagement_invalid_roe(client: TestClient) -> None:
    token = _bootstrap(client)
    bad = {**_VALID_ROE, "window": "janela-invalida"}
    resp = client.post(
        "/api/engagements",
        headers=_auth(token),
        json={"name": "Teste", "roe": bad},
    )
    assert resp.status_code == 422
    assert "janela" in resp.json()["detail"].lower()


def test_engagement_sem_janela_e_aceito(client: TestClient) -> None:
    """Janela em branco = cliente nao restringiu data: selar o engajamento deve passar."""
    token = _bootstrap(client)
    roe = {**_VALID_ROE, "window": None}
    resp = client.post(
        "/api/engagements",
        headers=_auth(token),
        json={"name": "Sem janela", "roe": roe, "objective": ""},
    )
    assert resp.status_code == 201, resp.text
    assert resp.json()["roe"]["window"] is None


def test_update_engagement_edita_janela(client: TestClient) -> None:
    token = _bootstrap(client)
    headers = _auth(token)
    created = client.post(
        "/api/engagements", headers=headers, json={"name": "ACME Web", "roe": _VALID_ROE}
    )
    eid = created.json()["id"]

    new_roe = {**_VALID_ROE, "window": "2026-01-01..2026-12-31"}
    resp = client.put(
        f"/api/engagements/{eid}",
        headers=headers,
        json={"name": "ACME Web v2", "roe": new_roe, "objective": "pegar as flags"},
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["id"] == eid  # mesmo engajamento
    assert body["name"] == "ACME Web v2"
    assert body["roe"]["window"] == "2026-01-01..2026-12-31"
    assert body["objective"] == "pegar as flags"

    # RoE invalida no update e recusada
    bad = client.put(
        f"/api/engagements/{eid}",
        headers=headers,
        json={"name": "x", "roe": {**_VALID_ROE, "window": "janela-invalida"}},
    )
    assert bad.status_code == 422


def test_expand_on_pivot_escolha_do_analista(client: TestClient) -> None:
    # A escolha do analista na criacao/edicao do engajamento precisa chegar na RoE,
    # para o motor nao perguntar de novo em runtime. Default = True (comportamento atual).
    token = _bootstrap(client)
    headers = _auth(token)

    # Sem o campo: default True (nada muda para quem ja usava).
    default = client.post(
        "/api/engagements", headers=headers, json={"name": "Padrao", "roe": _VALID_ROE}
    )
    assert default.status_code == 201, default.text
    assert default.json()["roe"]["expand_on_pivot"] is True

    # Opt-out explicito do analista: persiste como False de ponta a ponta.
    optout = client.post(
        "/api/engagements",
        headers=headers,
        json={"name": "Sem pivot", "roe": {**_VALID_ROE, "expand_on_pivot": False}},
    )
    assert optout.status_code == 201, optout.text
    eid = optout.json()["id"]
    assert optout.json()["roe"]["expand_on_pivot"] is False
    fetched = client.get(f"/api/engagements/{eid}", headers=headers).json()
    assert fetched["roe"]["expand_on_pivot"] is False

    # Edicao religa o pivot.
    upd = client.put(
        f"/api/engagements/{eid}",
        headers=headers,
        json={"name": "Sem pivot", "roe": {**_VALID_ROE, "expand_on_pivot": True}},
    )
    assert upd.status_code == 200, upd.text
    assert upd.json()["roe"]["expand_on_pivot"] is True


def test_engagement_and_scan_flow(client: TestClient) -> None:
    token = _bootstrap(client)
    headers = _auth(token)

    created = client.post(
        "/api/engagements",
        headers=headers,
        json={"name": "ACME Web", "roe": _VALID_ROE},
    )
    assert created.status_code == 201, created.text
    engagement_id = created.json()["id"]

    assert len(client.get("/api/engagements", headers=headers).json()) == 1

    # alvo fora de escopo e recusado antes de disparar
    off = client.post(
        f"/api/engagements/{engagement_id}/scans",
        headers=headers,
        json={"target": "https://nao-autorizado.test", "scan_mode": "quick"},
    )
    assert off.status_code == 422

    # alvo em escopo dispara e completa (executor sincrono)
    launched = client.post(
        f"/api/engagements/{engagement_id}/scans",
        headers=headers,
        json={"target": "https://app.example.com", "scan_mode": "balanced"},
    )
    assert launched.status_code == 202, launched.text
    scan_id = launched.json()["id"]

    scan = client.get(f"/api/scans/{scan_id}", headers=headers).json()
    assert scan["status"] == "completed"
    assert scan["finding_count"] == 1
    assert scan["turns"] == 4

    graph = client.get(f"/api/scans/{scan_id}/graph", headers=headers).json()
    assert graph["live"] is True
    kinds = {n["kind"] for n in graph["nodes"]}
    assert {"orchestrator", "target", "agent", "finding"} <= kinds

    findings = client.get(f"/api/scans/{scan_id}/findings", headers=headers).json()
    assert len(findings) == 1
    assert findings[0]["severity"] == "high"
    # O-007: proveniencia chega ao cliente (alvo, evidencia, vetor, referencias)
    assert findings[0]["affected_components"] == ["https://app.example.com/login"]
    assert findings[0]["evidence_ids"] == ["flow-42"]
    assert findings[0]["cvss_vector"].startswith("CVSS:3.1")
    assert findings[0]["references"] == ["https://owasp.org/sqli"]

    report = client.get(f"/api/scans/{scan_id}/report", params={"format": "md"}, headers=headers)
    assert report.status_code == 200
    assert "attachment" in report.headers["content-disposition"]
    assert b"SQLi no login" in report.content

    bad_fmt = client.get(f"/api/scans/{scan_id}/report", params={"format": "xlsx"}, headers=headers)
    assert bad_fmt.status_code == 400


def test_llm_settings_unconfigured_then_saved(client: TestClient) -> None:
    token = _bootstrap(client)
    headers = _auth(token)

    # sem config ainda
    initial = client.get("/api/settings/llm", headers=headers)
    assert initial.status_code == 200
    assert initial.json()["configured"] is False

    # provider local nao exige key, so api_base + model
    saved = client.put(
        "/api/settings/llm",
        headers=headers,
        json={
            "provider": "local",
            "model": "ollama/llama3",
            "api_base": "http://localhost:11434",
            "fallback_models": [],
        },
    )
    assert saved.status_code == 200, saved.text
    body = saved.json()
    assert body["configured"] is True
    assert body["provider"] == "local"
    assert body["api_key_set"] is False
    assert "api_key" not in body  # a key nunca volta pela API

    # persistiu
    again = client.get("/api/settings/llm", headers=headers).json()
    assert again["configured"] is True
    assert again["model"] == "ollama/llama3"


def test_llm_settings_openrouter_requires_key(client: TestClient) -> None:
    headers = _auth(_bootstrap(client))
    resp = client.put(
        "/api/settings/llm",
        headers=headers,
        json={"provider": "openrouter", "model": "deepseek/deepseek-chat"},
    )
    assert resp.status_code == 422
    assert "key" in resp.json()["detail"].lower()


def test_delete_engagement(client: TestClient) -> None:
    headers = _auth(_bootstrap(client))
    created = client.post(
        "/api/engagements", headers=headers, json={"name": "Alvo X", "roe": _VALID_ROE}
    )
    eid = created.json()["id"]
    assert client.delete(f"/api/engagements/{eid}", headers=headers).status_code == 204
    assert client.get(f"/api/engagements/{eid}", headers=headers).status_code == 404
    assert client.get("/api/engagements", headers=headers).json() == []
    # deletar o que nao existe e 404
    assert client.delete(f"/api/engagements/{eid}", headers=headers).status_code == 404


def test_scan_requires_existing_engagement(client: TestClient) -> None:
    token = _bootstrap(client)
    resp = client.post(
        "/api/engagements/eng_missing/scans",
        headers=_auth(token),
        json={"target": "https://app.example.com"},
    )
    assert resp.status_code == 404


# ---------------------------------------------------------------------------
# Mapeamento de erro do push para o SysReptor (POST /scans/{id}/sysreptor).
#
# SysReptorError herda de RuntimeError. O handler deve distinguir os dois:
#   - SysReptorError (falha de upstream)        -> 502 BAD_GATEWAY
#   - RuntimeError simples ("nao configurado")  -> 400 BAD_REQUEST
# Regressao do S1045: com a ordem errada dos except, todo SysReptorError caía
# no ramo RuntimeError e virava 400 (o 502 era inalcancavel).
# ---------------------------------------------------------------------------


class _ScanStubStore:
    """Store minimo: get_scan sempre devolve um scan (sentinela truthy)."""

    def get_scan(self, scan_id: str) -> object:
        return object()


class _RaisingService:
    """Service cujo push_to_sysreptor levanta a excecao configurada."""

    def __init__(self, exc: Exception) -> None:
        self._exc = exc

    def push_to_sysreptor(self, scan: object) -> tuple[str, int]:
        raise self._exc


def _sysreptor_client(tmp_path: Path, exc: Exception) -> TestClient:
    from anubis.portal.app import create_app
    from anubis.portal.deps import get_current_user

    settings = PortalSettings(
        data_dir=tmp_path / "portal",
        secret_key="test-secret-key-fixed",  # noqa: S106 - chave de teste
        session_max_age=3600,
    )
    app = create_app(
        settings=settings,
        store=_ScanStubStore(),  # type: ignore[arg-type]
        service=_RaisingService(exc),  # type: ignore[arg-type]
    )
    app.dependency_overrides[get_current_user] = lambda: object()
    return TestClient(app)


def test_push_sysreptor_error_vira_502(tmp_path: Path) -> None:
    from anubis.report.sysreptor_client import SysReptorError

    client = _sysreptor_client(tmp_path, SysReptorError("upstream 500"))
    resp = client.post("/api/scans/scan-x/sysreptor")
    assert resp.status_code == 502, resp.text
    assert "upstream 500" in resp.json()["detail"]


def test_push_runtime_error_simples_vira_400(tmp_path: Path) -> None:
    client = _sysreptor_client(tmp_path, RuntimeError("SysReptor nao configurado"))
    resp = client.post("/api/scans/scan-x/sysreptor")
    assert resp.status_code == 400, resp.text
    assert "nao configurado" in resp.json()["detail"]
