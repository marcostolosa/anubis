"""Memoria do alvo no portal: ``ScanService.findings_memory`` + rota /memory.

Diff determinístico no nivel do servico (datas e findings controlados) e a rota
GET /api/scans/{id}/memory exercitada no caso sem teste anterior e no 404.
"""

from __future__ import annotations

import secrets
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from anubis.config.settings import Settings
from anubis.core.runner import EXIT_FINDINGS, ScanRequest, ScanResult
from anubis.graph.models import Finding, Severity
from anubis.portal.app import create_app
from anubis.portal.config import PortalSettings
from anubis.portal.models import Engagement, RoE, ScanRun, ScanStatus
from anubis.portal.service import InlineExecutor, ScanService
from anubis.portal.store import PortalStore

_ROE = RoE(
    client="ACME Corp",
    in_scope=["*.example.com", "example.com"],
    out_of_scope=["admin.example.com"],
    window="2020-01-01..2099-12-31",
    timezone="UTC",
    authorized_by="CISO ACME",
)
_TARGET = "https://app.example.com"


def _service(tmp_path: Path) -> tuple[ScanService, PortalStore, PortalSettings]:
    settings = PortalSettings(
        data_dir=tmp_path / "portal",
        secret_key="test-secret-key-fixed",  # noqa: S106 - chave de teste
        session_max_age=3600,
    )
    store = PortalStore(settings.data_dir / "portal.json")
    base = Settings(runs_dir=tmp_path / "runs")

    def _runner(request: ScanRequest, s: Settings) -> ScanResult:
        return ScanResult(exit_code=EXIT_FINDINGS, findings=[], turns=1)

    service = ScanService(
        store, settings, runner=_runner, executor=InlineExecutor(), base_settings=base
    )
    return service, store, settings


def _f(fid: str, title: str, sev: Severity = Severity.HIGH) -> Finding:
    return Finding(id=fid, title=title, severity=sev)


# -- servico (diff determinístico) ------------------------------------------
def test_findings_memory_sem_teste_anterior(tmp_path: Path) -> None:
    service, store, _ = _service(tmp_path)
    eng = Engagement(name="ACME", roe=_ROE, created_by="u")
    store.add_engagement(eng)
    scan = ScanRun(
        engagement_id=eng.id, target=_TARGET, created_by="u", status=ScanStatus.COMPLETED
    )
    store.add_scan(scan)
    prior, diff = service.findings_memory(scan)
    assert prior is None
    assert diff.fixed == [] and diff.still_open == [] and diff.new == []


def test_findings_memory_diff_com_run_anterior(tmp_path: Path) -> None:
    service, store, _ = _service(tmp_path)
    eng = Engagement(name="ACME", roe=_ROE, created_by="u")
    store.add_engagement(eng)
    old = ScanRun(
        engagement_id=eng.id, target=_TARGET, created_by="u",
        status=ScanStatus.COMPLETED, created_at=datetime(2026, 12, 1, tzinfo=UTC),
    )
    new = ScanRun(
        engagement_id=eng.id, target=_TARGET, created_by="u",
        status=ScanStatus.COMPLETED, created_at=datetime(2026, 12, 5, tzinfo=UTC),
    )
    store.add_scan(old)
    store.add_scan(new)
    service._write_findings(old, [_f("a", "SQLi"), _f("b", "XSS", Severity.MEDIUM)])
    service._write_findings(new, [_f("c", "XSS", Severity.MEDIUM), _f("d", "SSRF")])

    prior, diff = service.findings_memory(new)
    assert prior is not None and prior.id == old.id
    assert {f.title for f in diff.fixed} == {"SQLi"}
    assert {f.title for f in diff.still_open} == {"XSS"}
    assert {f.title for f in diff.new} == {"SSRF"}


# -- rota HTTP --------------------------------------------------------------
@pytest.fixture
def client(tmp_path: Path) -> Iterator[TestClient]:
    service, store, settings = _service(tmp_path)
    app = create_app(settings=settings, store=store, service=service)
    with TestClient(app) as c:
        yield c


def _headers(client: TestClient) -> dict[str, str]:
    pw = secrets.token_hex(16)
    client.post("/api/auth/register", json={"username": "marcos", "password": pw})
    login = client.post("/api/auth/login", json={"username": "marcos", "password": pw})
    return {"Authorization": f"Bearer {login.json()['token']}"}


def test_rota_memory_sem_anterior(client: TestClient) -> None:
    headers = _headers(client)
    eng = client.post(
        "/api/engagements", headers=headers, json={"name": "ACME", "roe": _ROE.model_dump()}
    )
    eid = eng.json()["id"]
    launched = client.post(
        f"/api/engagements/{eid}/scans",
        headers=headers,
        json={"target": _TARGET, "scan_mode": "balanced"},
    )
    scan_id = launched.json()["id"]
    resp = client.get(f"/api/scans/{scan_id}/memory", headers=headers)
    assert resp.status_code == 200
    body = resp.json()
    assert body["previous_scan_id"] is None
    assert body["fixed"] == [] and body["new"] == [] and body["still_open"] == []


def test_rota_memory_404_sem_scan(client: TestClient) -> None:
    headers = _headers(client)
    assert client.get("/api/scans/scan_missing/memory", headers=headers).status_code == 404
