"""Cobertura extra da API do portal: cockpit do scan e config do Caido.

Reaproveita o padrao de ``test_portal`` (motor mockado + executor sincrono) e
exercita as rotas de transcript, interrupt, message, discoveries, artifacts e
flows, alem do GET/PUT de settings/caido. Sem rede nem Docker.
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
_PASSWORD = secrets.token_hex(16)


def _fake_runner(request: ScanRequest, settings: Settings) -> ScanResult:
    finding = Finding(id="F-1", title="SQLi", severity=Severity.HIGH)
    store = GraphStore.create(settings.runs_dir, "run-test", target=request.target)
    store.add_asset("endpoint", request.target, attributes={"seed": "target"})
    store.add_finding(finding)
    store.save()
    return ScanResult(exit_code=EXIT_FINDINGS, findings=[finding], turns=2)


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
        store, settings, runner=_fake_runner, executor=InlineExecutor(), base_settings=base
    )
    app = create_app(settings=settings, store=store, service=service)
    with TestClient(app) as test_client:
        yield test_client


def _headers(client: TestClient) -> dict[str, str]:
    client.post("/api/auth/register", json={"username": "marcos", "password": _PASSWORD})
    login = client.post("/api/auth/login", json={"username": "marcos", "password": _PASSWORD})
    return {"Authorization": f"Bearer {login.json()['token']}"}


def _launch_scan(client: TestClient, headers: dict[str, str]) -> str:
    eng = client.post("/api/engagements", headers=headers, json={"name": "ACME", "roe": _VALID_ROE})
    eid = eng.json()["id"]
    launched = client.post(
        f"/api/engagements/{eid}/scans",
        headers=headers,
        json={"target": "https://app.example.com", "scan_mode": "balanced"},
    )
    return launched.json()["id"]


# -- cockpit do scan --------------------------------------------------------
def test_transcript_vazio(client: TestClient) -> None:
    headers = _headers(client)
    scan_id = _launch_scan(client, headers)
    resp = client.get(f"/api/scans/{scan_id}/transcript", headers=headers)
    assert resp.status_code == 200
    body = resp.json()
    assert "events" in body and "cursor" in body


def test_interrupt_e_message(client: TestClient) -> None:
    headers = _headers(client)
    scan_id = _launch_scan(client, headers)
    assert client.post(f"/api/scans/{scan_id}/interrupt", headers=headers).status_code == 202
    msg = client.post(
        f"/api/scans/{scan_id}/message",
        headers=headers,
        json={"text": "foca no upload", "to": "recon-web"},
    )
    assert msg.status_code == 202


def test_discoveries(client: TestClient) -> None:
    headers = _headers(client)
    scan_id = _launch_scan(client, headers)
    resp = client.get(f"/api/scans/{scan_id}/discoveries", headers=headers)
    assert resp.status_code == 200
    body = resp.json()
    assert "assets" in body and "notes" in body


def test_artifacts_e_flows_vazios(client: TestClient) -> None:
    headers = _headers(client)
    scan_id = _launch_scan(client, headers)
    arts = client.get(f"/api/scans/{scan_id}/artifacts", headers=headers)
    assert arts.status_code == 200
    assert arts.json()["screenshots"] == []

    flows = client.get(f"/api/scans/{scan_id}/flows", headers=headers)
    assert flows.status_code == 200
    assert flows.json()["flows"] == []

    # sem captura com corpos: detalhe de flow e 404
    assert client.get(f"/api/scans/{scan_id}/flows/0", headers=headers).status_code == 404


def test_artifact_file_inexistente_404(client: TestClient) -> None:
    headers = _headers(client)
    scan_id = _launch_scan(client, headers)
    resp = client.get(f"/api/scans/{scan_id}/artifacts/nao-existe.png", headers=headers)
    assert resp.status_code == 404


def test_scan_subrotas_404_sem_scan(client: TestClient) -> None:
    headers = _headers(client)
    for sub in ("transcript", "discoveries", "artifacts", "flows"):
        resp = client.get(f"/api/scans/scan_missing/{sub}", headers=headers)
        assert resp.status_code == 404, sub


# -- settings/caido ---------------------------------------------------------
def test_caido_get_default_desligado(client: TestClient) -> None:
    headers = _headers(client)
    resp = client.get("/api/settings/caido", headers=headers)
    assert resp.status_code == 200
    body = resp.json()
    assert body["enabled"] is False
    assert body["configured"] is False


def test_caido_put_liga_com_chaves(client: TestClient) -> None:
    headers = _headers(client)
    resp = client.put(
        "/api/settings/caido",
        headers=headers,
        json={"enabled": True, "registration_key": "ckey_x", "pat": "caido_y"},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["enabled"] is True
    assert body["configured"] is True  # enabled + key + pat
    assert body["key_set"] is True and body["pat_set"] is True
    assert "registration_key" not in body  # segredos nunca voltam
    assert "pat" not in body
