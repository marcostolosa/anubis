"""Testes do ``ScanService`` do portal.

Exercita o servico direto (sem a camada FastAPI): ciclo de vida do scan via
``InlineExecutor``, I/O em disco (transcript, inbox, control, artefatos), dedupe
de findings, protecao anti path-traversal e anti zip-slip, e o nome do projeto
no SysReptor. O motor e sempre mockado.
"""

from __future__ import annotations

import io
import json
import zipfile
from pathlib import Path

from anubis.config.settings import Settings
from anubis.core.runner import (
    EXIT_ERROR,
    EXIT_FINDINGS,
    EXIT_REFUSED,
    ScanRequest,
    ScanResult,
)
from anubis.graph.models import Finding, Severity
from anubis.portal.config import PortalSettings
from anubis.portal.models import Engagement, RoE, ScanRun, ScanStatus
from anubis.portal.service import (
    InlineExecutor,
    ScanService,
    _sysreptor_project_name,
)
from anubis.portal.store import PortalStore

_ROE = RoE(
    client="ACME Corp",
    in_scope=["*.example.com", "example.com"],
    out_of_scope=["admin.example.com"],
    window="2020-01-01..2099-12-31",
    timezone="UTC",
    authorized_by="CISO ACME",
)


def _make(tmp_path: Path, runner=None) -> tuple[ScanService, PortalStore, PortalSettings]:
    settings = PortalSettings(
        data_dir=tmp_path / "portal",
        secret_key="test-secret-key-fixed",  # noqa: S106 - chave de teste
        session_max_age=3600,
    )
    store = PortalStore(settings.data_dir / "portal.json")
    base = Settings(runs_dir=tmp_path / "runs")

    def _default_runner(request: ScanRequest, s: Settings) -> ScanResult:
        return ScanResult(exit_code=EXIT_FINDINGS, findings=[], turns=1)

    service = ScanService(
        store,
        settings,
        runner=runner or _default_runner,
        executor=InlineExecutor(),
        base_settings=base,
    )
    return service, store, settings


def _engagement(store: PortalStore) -> Engagement:
    eng = Engagement(name="ACME Web", roe=_ROE, created_by="usr_1")
    store.add_engagement(eng)
    return eng


def _scan(store: PortalStore, eng: Engagement, **kw: object) -> ScanRun:
    scan = ScanRun(
        engagement_id=eng.id,
        target="https://app.example.com",
        created_by="usr_1",
        **kw,  # type: ignore[arg-type]
    )
    store.add_scan(scan)
    return scan


# -- store_source_zip -------------------------------------------------------
def _zip_bytes(members: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, data in members.items():
            zf.writestr(name, data)
    return buf.getvalue()


def test_store_source_zip_extrai(tmp_path: Path) -> None:
    svc, _, _ = _make(tmp_path)
    data = _zip_bytes({"a.py": b"print(1)", "pkg/b.py": b"x=1"})
    dest, count = svc.store_source_zip(data)
    assert count == 2
    assert (Path(dest) / "a.py").read_bytes() == b"print(1)"
    assert (Path(dest) / "pkg" / "b.py").exists()


def test_store_source_zip_ignora_zip_slip(tmp_path: Path) -> None:
    svc, _, _ = _make(tmp_path)
    data = _zip_bytes({"ok.py": b"1", "../escapou.py": b"evil"})
    dest, count = svc.store_source_zip(data)
    assert count == 1  # o membro que escapa do destino e ignorado
    assert (Path(dest) / "ok.py").exists()
    assert not (Path(dest).parent / "escapou.py").exists()


def test_store_source_zip_invalido(tmp_path: Path) -> None:
    svc, _, _ = _make(tmp_path)
    try:
        svc.store_source_zip(b"nao e um zip")
    except ValueError as exc:
        assert "zip" in str(exc).lower()
    else:  # pragma: no cover - deve levantar
        raise AssertionError("esperava ValueError")


# -- ciclo de vida do scan --------------------------------------------------
def test_run_completed_grava_findings(tmp_path: Path) -> None:
    finding = Finding(id="F-1", title="XSS refletido", severity=Severity.MEDIUM)

    def runner(request: ScanRequest, s: Settings) -> ScanResult:
        return ScanResult(exit_code=EXIT_FINDINGS, findings=[finding], turns=5)

    svc, store, _ = _make(tmp_path, runner)
    eng = _engagement(store)
    scan = _scan(store, eng)
    svc.launch(eng, scan)

    saved = store.get_scan(scan.id)
    assert saved is not None
    assert saved.status == ScanStatus.COMPLETED
    assert saved.finding_count == 1
    assert saved.turns == 5
    assert saved.finished_at is not None
    assert [f.title for f in svc.load_findings(saved)] == ["XSS refletido"]


def test_run_refused(tmp_path: Path) -> None:
    def runner(request: ScanRequest, s: Settings) -> ScanResult:
        return ScanResult(exit_code=EXIT_REFUSED, findings=[], refused_reason="fora de escopo")

    svc, store, _ = _make(tmp_path, runner)
    eng = _engagement(store)
    scan = _scan(store, eng)
    svc.launch(eng, scan)

    saved = store.get_scan(scan.id)
    assert saved is not None
    assert saved.status == ScanStatus.REFUSED
    assert saved.refused_reason == "fora de escopo"


def test_run_exit_error_vira_failed(tmp_path: Path) -> None:
    def runner(request: ScanRequest, s: Settings) -> ScanResult:
        return ScanResult(exit_code=EXIT_ERROR, findings=[])

    svc, store, _ = _make(tmp_path, runner)
    eng = _engagement(store)
    scan = _scan(store, eng)
    svc.launch(eng, scan)

    assert store.get_scan(scan.id).status == ScanStatus.FAILED  # type: ignore[union-attr]


def test_run_excecao_vira_failed(tmp_path: Path) -> None:
    def runner(request: ScanRequest, s: Settings) -> ScanResult:
        raise RuntimeError("motor explodiu")

    svc, store, _ = _make(tmp_path, runner)
    eng = _engagement(store)
    scan = _scan(store, eng)
    svc.launch(eng, scan)

    saved = store.get_scan(scan.id)
    assert saved is not None
    assert saved.status == ScanStatus.FAILED
    assert "motor explodiu" in (saved.refused_reason or "")


# -- findings ---------------------------------------------------------------
def test_load_findings_deduplica_por_titulo(tmp_path: Path) -> None:
    svc, store, _ = _make(tmp_path)
    eng = _engagement(store)
    scan = _scan(store, eng)
    dups = [
        Finding(id="F-1", title="SQLi no login", severity=Severity.HIGH),
        Finding(id="F-2", title="SQLi no login", severity=Severity.HIGH),
    ]
    svc._write_findings(scan, dups)
    loaded = svc.load_findings(scan)
    assert len(loaded) == 1


def test_load_findings_sem_arquivo(tmp_path: Path) -> None:
    svc, store, _ = _make(tmp_path)
    eng = _engagement(store)
    scan = _scan(store, eng)
    # sem findings.json e sem grafo vivo: lista vazia
    assert svc.load_findings(scan) == []


# -- transcript / discoveries ----------------------------------------------
def _write_transcript(svc: ScanService, scan: ScanRun, events: list[dict[str, object]]) -> None:
    scan_dir = svc._scan_dir(scan)
    scan_dir.mkdir(parents=True, exist_ok=True)
    with (scan_dir / "transcript.jsonl").open("w", encoding="utf-8") as fh:
        for ev in events:
            fh.write(json.dumps(ev) + "\n")


def test_transcript_cursor_e_linha_invalida(tmp_path: Path) -> None:
    svc, store, _ = _make(tmp_path)
    eng = _engagement(store)
    scan = _scan(store, eng)
    scan_dir = svc._scan_dir(scan)
    scan_dir.mkdir(parents=True, exist_ok=True)
    linhas = [
        '{"kind":"message","text":"ola"}',
        "lixo nao-json",
        '{"kind":"phase_changed","phase":"recon"}',
    ]
    (scan_dir / "transcript.jsonl").write_text("\n".join(linhas) + "\n", encoding="utf-8")
    events, cursor = svc.transcript(scan, after=0)
    assert cursor == 3  # conta todas as linhas
    assert len(events) == 2  # a linha invalida e descartada
    # cursor avanca: nada novo depois do fim
    assert svc.transcript(scan, after=cursor) == ([], 3)


def test_transcript_sem_arquivo(tmp_path: Path) -> None:
    svc, store, _ = _make(tmp_path)
    eng = _engagement(store)
    scan = _scan(store, eng)
    assert svc.transcript(scan, after=7) == ([], 7)


def test_discoveries_extrai_notes(tmp_path: Path) -> None:
    svc, store, _ = _make(tmp_path)
    eng = _engagement(store)
    scan = _scan(store, eng)
    _write_transcript(
        svc,
        scan,
        [
            {"kind": "tool_call", "tool": "notes", "args": json.dumps({"note": "porta 80 aberta"})},
            {"kind": "tool_call", "tool": "nmap", "args": "irrelevante"},
            {"kind": "message", "text": "oi"},
        ],
    )
    assets, notes = svc.discoveries(scan)
    assert assets == []  # sem dual-graph
    assert notes == ["porta 80 aberta"]


# -- prior context (reteste) ------------------------------------------------
def test_prior_context_resume_do_ultimo_teste(tmp_path: Path) -> None:
    svc, store, _ = _make(tmp_path)
    eng = _engagement(store)
    prior = _scan(store, eng)
    prior.status = ScanStatus.COMPLETED
    store.save_scan(prior)
    svc._write_findings(prior, [Finding(id="F-9", title="IDOR", severity=Severity.HIGH)])

    novo = ScanRun(engagement_id=eng.id, target="https://app.example.com", created_by="usr_1")
    store.add_scan(novo)
    ctx = svc._prior_context(eng, novo)
    assert "Teste anterior" in ctx
    assert "IDOR" in ctx


def test_prior_context_vazio_quando_primeiro(tmp_path: Path) -> None:
    svc, store, _ = _make(tmp_path)
    eng = _engagement(store)
    scan = _scan(store, eng)
    assert svc._prior_context(eng, scan) == ""


# -- cockpit: interrupt / mensagem -----------------------------------------
def test_request_interrupt_grava_control(tmp_path: Path) -> None:
    svc, store, _ = _make(tmp_path)
    eng = _engagement(store)
    scan = _scan(store, eng)
    svc.request_interrupt(scan)
    control = svc._scan_dir(scan) / "control.json"
    assert json.loads(control.read_text(encoding="utf-8")) == {"interrupt": True}


def test_send_message_inbox_e_echo(tmp_path: Path) -> None:
    svc, store, _ = _make(tmp_path)
    eng = _engagement(store)
    scan = _scan(store, eng)
    svc.send_message(scan, "foca no upload", to="recon-web")
    scan_dir = svc._scan_dir(scan)

    inbox = (scan_dir / "inbox.jsonl").read_text(encoding="utf-8").strip()
    assert json.loads(inbox) == {"text": "foca no upload", "to": "recon-web"}

    echo = json.loads((scan_dir / "transcript.jsonl").read_text(encoding="utf-8").strip())
    assert echo["kind"] == "analyst"
    assert echo["agent"] == "recon-web"  # lane = destino quando nao e master/all
    assert echo["text"] == "foca no upload"


def test_send_message_master_vira_orchestrator(tmp_path: Path) -> None:
    svc, store, _ = _make(tmp_path)
    eng = _engagement(store)
    scan = _scan(store, eng)
    svc.send_message(scan, "status?", to="master")
    echo = json.loads(
        (svc._scan_dir(scan) / "transcript.jsonl").read_text(encoding="utf-8").strip()
    )
    assert echo["agent"] == "orchestrator"


# -- artefatos --------------------------------------------------------------
def test_list_artifacts_screenshots_e_flows(tmp_path: Path) -> None:
    svc, store, _ = _make(tmp_path)
    eng = _engagement(store)
    scan = _scan(store, eng)
    scan_dir = svc._scan_dir(scan)
    (scan_dir / "evidence").mkdir(parents=True, exist_ok=True)
    (scan_dir / "evidence" / "poc.png").write_bytes(b"\x89PNG\r\n")
    proxy = scan_dir / "runs" / "proxy"
    proxy.mkdir(parents=True, exist_ok=True)
    (proxy / "flows.mitm").write_bytes(b"xxxx")
    (proxy / "flows.jsonl").write_text('{"a":1}\n\n{"b":2}\n', encoding="utf-8")

    out = svc.list_artifacts(scan)
    shots = out["screenshots"]
    assert isinstance(shots, list) and shots[0]["name"] == "poc.png"
    flows = out["flows"]
    assert flows["count"] == 2  # linhas em branco nao contam
    assert flows["bytes"] == 4


def test_list_artifacts_vazio(tmp_path: Path) -> None:
    svc, store, _ = _make(tmp_path)
    eng = _engagement(store)
    scan = _scan(store, eng)
    out = svc.list_artifacts(scan)
    assert out == {"screenshots": [], "flows": {"count": 0, "bytes": 0}}


def test_artifact_file_dentro_de_evidence(tmp_path: Path) -> None:
    svc, store, _ = _make(tmp_path)
    eng = _engagement(store)
    scan = _scan(store, eng)
    evidence = svc._scan_dir(scan) / "evidence"
    evidence.mkdir(parents=True, exist_ok=True)
    (evidence / "shot.png").write_bytes(b"x")
    assert svc.artifact_file(scan, "shot.png") is not None


def test_artifact_file_bloqueia_traversal(tmp_path: Path) -> None:
    svc, store, _ = _make(tmp_path)
    eng = _engagement(store)
    scan = _scan(store, eng)
    (svc._scan_dir(scan) / "evidence").mkdir(parents=True, exist_ok=True)
    assert svc.artifact_file(scan, "../../secret.txt") is None
    assert svc.artifact_file(scan, "inexistente.png") is None


def test_purge_scan_dir(tmp_path: Path) -> None:
    svc, store, _ = _make(tmp_path)
    eng = _engagement(store)
    scan = _scan(store, eng)
    scan_dir = svc._scan_dir(scan)
    scan_dir.mkdir(parents=True, exist_ok=True)
    (scan_dir / "transcript.jsonl").write_text("x", encoding="utf-8")
    svc.purge_scan_dir(scan.id)
    assert not scan_dir.exists()
    # idempotente: apagar de novo nao levanta
    svc.purge_scan_dir(scan.id)


# -- flows (proxy vazio) ----------------------------------------------------
def test_list_flows_e_detail_vazio(tmp_path: Path) -> None:
    svc, store, _ = _make(tmp_path)
    eng = _engagement(store)
    scan = _scan(store, eng)
    out = svc.list_flows(scan)
    assert out == {"flows": [], "has_detail": False}
    assert svc.flow_detail(scan, 0) is None


# -- push ao SysReptor ------------------------------------------------------
def test_push_sysreptor_sem_config_levanta(tmp_path: Path) -> None:
    svc, store, _ = _make(tmp_path)
    eng = _engagement(store)
    scan = _scan(store, eng)
    try:
        svc.push_to_sysreptor(scan)
    except RuntimeError as exc:
        assert "configurado" in str(exc).lower()
    else:  # pragma: no cover
        raise AssertionError("esperava RuntimeError")


# -- nome do projeto no SysReptor ------------------------------------------
def test_sysreptor_project_name_com_cliente() -> None:
    eng = Engagement(name="Pentest Web", roe=_ROE, created_by="u")
    scan = ScanRun(engagement_id=eng.id, target="app.example.com", created_by="u")
    name = _sysreptor_project_name(eng, scan)
    assert name == "Pentest Web - ACME Corp (app.example.com)"


def test_sysreptor_project_name_sem_cliente() -> None:
    roe = RoE(in_scope=["example.com"])
    eng = Engagement(name="Pentest Web", roe=roe, created_by="u")
    scan = ScanRun(engagement_id=eng.id, target="app.example.com", created_by="u")
    assert _sysreptor_project_name(eng, scan) == "Pentest Web (app.example.com)"


def test_sysreptor_project_name_sem_engajamento() -> None:
    scan = ScanRun(engagement_id="x", target="app.example.com", created_by="u")
    name = _sysreptor_project_name(None, scan)
    assert name.startswith("ANUBIS - app.example.com (")


# -- live_view --------------------------------------------------------------
def test_live_view_topologia_base(tmp_path: Path) -> None:
    svc, store, _ = _make(tmp_path)
    eng = _engagement(store)
    scan = _scan(store, eng)
    view = svc.live_view(scan)
    # sem dual-graph: topologia base (nao ao vivo), mas com estrutura valida
    assert hasattr(view, "nodes")


# -- checkpoint / resume ----------------------------------------------------
def test_resume_checkpoint_monta_memoria(tmp_path: Path) -> None:
    svc, store, _ = _make(tmp_path)
    eng = _engagement(store)
    prior = _scan(store, eng, objective="pegar root.txt")
    prior.status = ScanStatus.COMPLETED
    store.save_scan(prior)
    svc._write_findings(prior, [Finding(id="F-1", title="LFI", severity=Severity.HIGH)])
    _write_transcript(
        svc,
        prior,
        [
            {"kind": "phase_changed", "phase": "exploitation"},
            {"kind": "message", "agent": "recon", "text": "porta 22 aberta"},
            {"kind": "standby", "reason": "aguardando operador"},
        ],
    )
    checkpoint = svc._resume_checkpoint(prior)
    assert "CHECKPOINT" in checkpoint
    assert "LFI" in checkpoint
    assert "exploitation" in checkpoint
    assert "root.txt" in checkpoint


def test_resume_setup_sem_resumed_from_cai_no_prior_context(tmp_path: Path) -> None:
    svc, store, _ = _make(tmp_path)
    eng = _engagement(store)
    scan = _scan(store, eng)
    run_id, ctx = svc._resume_setup(eng, scan)
    assert run_id is None
    assert ctx == ""  # primeiro scan: sem contexto


def test_resume_setup_semeia_grafo(tmp_path: Path) -> None:
    svc, store, _ = _make(tmp_path)
    eng = _engagement(store)
    prior = _scan(store, eng)
    prior.status = ScanStatus.COMPLETED
    store.save_scan(prior)
    # grafo do run anterior em scans/<prior>/runs/run-xyz/graph.json
    prior_graph = svc._scan_dir(prior) / "runs" / "run-xyz"
    prior_graph.mkdir(parents=True, exist_ok=True)
    (prior_graph / "graph.json").write_text("{}", encoding="utf-8")

    novo = _scan(store, eng, resumed_from=prior.id)
    novo.run_dir = str(svc._scan_dir(novo) / "runs")
    store.save_scan(novo)
    run_id, _ctx = svc._resume_setup(eng, novo)
    assert run_id == "run-xyz"
    # o grafo foi copiado para o runs_dir do novo scan
    assert (Path(novo.run_dir) / "run-xyz" / "graph.json").exists()


# -- dedupe para o relatorio (sem LLM) --------------------------------------
def test_dedupe_for_report_sem_llm_retorna_igual(tmp_path: Path) -> None:
    svc, store, _ = _make(tmp_path)
    _engagement(store)
    findings = [Finding(id="F-1", title="XSS", severity=Severity.LOW)]
    # sem LLM configurado: devolve a mesma lista (nunca pior que o dedup atual)
    assert svc._dedupe_for_report(findings) == findings


# -- push ao SysReptor (cliente fake) ---------------------------------------
class _FakeSysReptorClient:
    created: list[str] = []

    def __init__(self, base_url, token, design_id, template_id) -> None:  # noqa: ANN001
        pass

    def create_project(self, name: str) -> str:
        _FakeSysReptorClient.created.append(name)
        return "proj-1"

    def project_url(self, project_id: str) -> str:
        return f"http://sysreptor.local/{project_id}"

    def push_findings(self, project_id: str, findings) -> int:  # noqa: ANN001
        return len(list(findings))


def test_push_to_sysreptor_cria_e_reusa(monkeypatch, tmp_path: Path) -> None:  # noqa: ANN001
    from anubis.portal.models import SysReptorConfig

    svc, store, _ = _make(tmp_path)
    eng = _engagement(store)
    scan = _scan(store, eng)
    svc._write_findings(scan, [Finding(id="F-1", title="RCE", severity=Severity.CRITICAL)])
    store.set_sysreptor_config(
        SysReptorConfig(
            base_url="http://sysreptor.local",
            token="tok",  # noqa: S106 - token de teste
            design_id="d",
            finding_template_id="ft",
            configured=True,
        )
    )
    import anubis.report.sysreptor_client as sr

    _FakeSysReptorClient.created.clear()
    monkeypatch.setattr(sr, "SysReptorClient", _FakeSysReptorClient)

    url, sent = svc.push_to_sysreptor(scan)
    assert url == "http://sysreptor.local/proj-1"
    assert sent == 1
    saved = store.get_scan(scan.id)
    assert saved is not None and saved.sysreptor_project_id == "proj-1"
    assert _FakeSysReptorClient.created == ["ACME Web - ACME Corp (https://app.example.com)"]

    # reenvio: projeto ja existe -> nao cria de novo, so manda o delta
    url2, _ = svc.push_to_sysreptor(saved)
    assert url2 == "http://sysreptor.local/proj-1"
    assert _FakeSysReptorClient.created == ["ACME Web - ACME Corp (https://app.example.com)"]
