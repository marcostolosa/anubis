"""Servico de scans do portal: dispara ``execute_scan`` em background.

Cada scan roda numa thread (ou num executor injetado nos testes), com seu
proprio ``runs_dir`` e arquivo de escopo. O portal nunca contorna o guard: grava
a RoE como escopo e passa ``scope_file`` para o motor, que revalida de forma
independente com ``require_authorization``. O estado ao vivo do Graph of Agents
sai do dual-graph (``graph.json``) escrito pelo motor.
"""

from __future__ import annotations

import json
import shutil
import threading
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path
from typing import Protocol

from anubis.config.settings import Settings, load_settings
from anubis.core.runner import (
    EXIT_ERROR,
    EXIT_REFUSED,
    ScanRequest,
    ScanResult,
    execute_scan,
)
from anubis.graph.models import Asset, Finding
from anubis.portal.config import PortalSettings
from anubis.portal.graphview import (
    GraphView,
    assets_for_scan,
    findings_for_scan,
    view_for_scan,
)
from anubis.portal.llm_config import apply_to_settings, inject_env
from anubis.portal.models import Engagement, ScanRun, ScanStatus
from anubis.portal.scope_io import write_scope_file
from anubis.portal.store import PortalStore

#: Assinatura do motor de scan (injetavel para testes).
Runner = Callable[[ScanRequest, Settings], ScanResult]


class Executor(Protocol):
    """Minimo que o servico exige de um executor (ThreadPoolExecutor cumpre)."""

    def submit(self, fn: Callable[..., None], /, *args: object) -> object: ...


class InlineExecutor:
    """Executor sincrono para testes: roda a tarefa na hora."""

    def submit(self, fn: Callable[..., None], /, *args: object) -> None:
        fn(*args)


def _now() -> datetime:
    return datetime.now(UTC)


class ScanService:
    """Orquestra o ciclo de vida dos scans disparados pelo portal."""

    def __init__(
        self,
        store: PortalStore,
        portal_settings: PortalSettings,
        *,
        runner: Runner = execute_scan,
        executor: Executor | None = None,
        base_settings: Settings | None = None,
    ) -> None:
        self._store = store
        self._portal = portal_settings
        self._runner = runner
        self._executor: Executor = executor or ThreadPoolExecutor(
            max_workers=portal_settings.max_concurrent_scans,
            thread_name_prefix="anubis-scan",
        )
        self._base_settings = base_settings
        self._lock = threading.RLock()

    # -- diretorios --------------------------------------------------------
    def _scan_dir(self, scan: ScanRun) -> Path:
        return self._portal.data_dir / "scans" / scan.id

    def _findings_path(self, scan: ScanRun) -> Path:
        return self._scan_dir(scan) / "findings.json"

    def store_source_zip(self, data: bytes) -> tuple[str, int]:
        """Extrai um .zip de codigo-fonte (whitebox) numa pasta do portal.

        Protege contra zip-slip (ignora membros que escapam do destino). Devolve
        ``(caminho, numero_de_arquivos)``.
        """
        import io
        import uuid
        import zipfile

        dest = (self._portal.data_dir / "uploads" / uuid.uuid4().hex).resolve()
        dest.mkdir(parents=True, exist_ok=True)
        count = 0
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                for member in zf.infolist():
                    if member.is_dir():
                        continue
                    target = (dest / member.filename).resolve()
                    if target != dest and dest not in target.parents:
                        continue  # zip-slip: membro escapa do destino
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(zf.read(member))
                    count += 1
        except zipfile.BadZipFile as exc:
            raise ValueError(f"arquivo nao e um .zip valido: {exc}") from exc
        return str(dest), count

    # -- disparo -----------------------------------------------------------
    def launch(self, engagement: Engagement, scan: ScanRun) -> None:
        """Agenda o scan em background."""
        self._executor.submit(self._run, engagement, scan)

    def _run(self, engagement: Engagement, scan: ScanRun) -> None:
        scan.status = ScanStatus.RUNNING
        scan.started_at = _now()
        scan_dir = self._scan_dir(scan)
        scan.run_dir = str(scan_dir / "runs")
        self._store.save_scan(scan)

        try:
            scope_file = write_scope_file(engagement.roe, scan_dir / "scope.yml")
            base = self._base_settings or load_settings()
            settings = base.model_copy(update={"runs_dir": Path(scan.run_dir)})
            llm_cfg = self._store.get_llm_config()
            if llm_cfg is not None and llm_cfg.configured:
                inject_env(llm_cfg)
                settings = apply_to_settings(settings, llm_cfg)
            request = ScanRequest(
                target=scan.target,
                scope_file=scope_file,
                scan_mode=scan.scan_mode.value,
                non_interactive=True,
                control_dir=scan_dir,  # cockpit ao vivo: transcript + control + inbox
                # objetivo do scan (override) ou, se vazio, o do engajamento
                objective=scan.objective or engagement.objective,
                prior_context=self._prior_context(engagement, scan),
                source_dir=(
                    Path(scan.source_path)
                    if scan.source_path and Path(scan.source_path).is_dir()
                    else None
                ),
            )
            result = self._runner(request, settings)
        except Exception as exc:  # noqa: BLE001 - erro inesperado vira FAILED, nao derruba o worker
            scan.status = ScanStatus.FAILED
            scan.refused_reason = f"erro no portal: {exc}"
            scan.finished_at = _now()
            self._store.save_scan(scan)
            return

        self._finalize(scan, result)

    def _prior_context(self, engagement: Engagement, scan: ScanRun) -> str:
        """Resumo do ultimo teste no MESMO alvo (findings) para reteste. Vazio se e o 1o."""
        previous = [
            s
            for s in self._store.list_scans(engagement.id)
            if s.id != scan.id
            and s.target == scan.target
            and s.status in (ScanStatus.COMPLETED, ScanStatus.FAILED, ScanStatus.REFUSED)
            and s.created_at < scan.created_at
        ]
        if not previous:
            return ""
        previous.sort(key=lambda s: s.created_at, reverse=True)
        last = previous[0]
        findings = self.load_findings(last)
        when = last.created_at.date().isoformat()
        if not findings:
            return f"Teste anterior ({when}): nenhum finding provado."
        lines = [f"Teste anterior ({when}), {len(findings)} finding(s):"]
        for finding in findings[:20]:
            lines.append(
                f"- [{finding.severity.value}] {finding.title} "
                f"(status: {finding.status.value})"
            )
        return "\n".join(lines)

    def _finalize(self, scan: ScanRun, result: ScanResult) -> None:
        scan.exit_code = result.exit_code
        scan.turns = result.turns
        scan.finding_count = len(result.findings)
        scan.tokens_in = result.tokens_in
        scan.tokens_out = result.tokens_out
        scan.cached_tokens = result.cached_tokens
        scan.cost_usd = result.cost_usd
        scan.refused_reason = result.refused_reason
        scan.finished_at = _now()
        if result.exit_code == EXIT_REFUSED:
            scan.status = ScanStatus.REFUSED
        elif result.exit_code == EXIT_ERROR:
            scan.status = ScanStatus.FAILED
        else:
            scan.status = ScanStatus.COMPLETED
        self._write_findings(scan, result.findings)
        self._store.save_scan(scan)

    # -- findings ----------------------------------------------------------
    def _write_findings(self, scan: ScanRun, findings: list[Finding]) -> None:
        path = self._findings_path(scan)
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = [f.model_dump(mode="json") for f in findings]
        path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")

    def load_findings(self, scan: ScanRun) -> list[Finding]:
        """Findings do scan: do arquivo final, ou, durante o standby, do grafo vivo."""
        path = self._findings_path(scan)
        if path.exists():
            raw = json.loads(path.read_text(encoding="utf-8"))
            items = [Finding.model_validate(item) for item in raw]
            if items:
                return items
        # Antes do finalize (sessao viva/standby): le os findings do dual-graph.
        return findings_for_scan(scan)

    # -- live --------------------------------------------------------------
    def live_view(self, scan: ScanRun) -> GraphView:
        """Grafo do Graph of Agents ao vivo (dual-graph real ou topologia base)."""
        return view_for_scan(scan)

    # -- cockpit (console + controle) --------------------------------------
    def transcript(self, scan: ScanRun, after: int = 0) -> tuple[list[dict[str, object]], int]:
        """Eventos do run desde a linha ``after``. Devolve ``(eventos, novo_cursor)``."""
        path = self._scan_dir(scan) / "transcript.jsonl"
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except OSError:
            return [], after
        events: list[dict[str, object]] = []
        for raw in lines[after:]:
            try:
                parsed = json.loads(raw)
            except json.JSONDecodeError:
                continue
            if isinstance(parsed, dict):
                events.append(parsed)
        return events, len(lines)

    def purge_scan_dir(self, scan_id: str) -> None:
        """Apaga os arquivos em disco de um scan (evidencia, transcript, grafo)."""
        shutil.rmtree(self._portal.data_dir / "scans" / scan_id, ignore_errors=True)

    def discoveries(self, scan: ScanRun) -> tuple[list[Asset], list[str]]:
        """Descobertas do run: assets do grafo + notas do agente (do transcript).

        Funciona em todos os modos: os assets vem do dual-graph (modo deep) e as
        notas vem do transcript (a tool ``notes`` que o agente usa para registrar
        fatos como portas abertas, hosts e servicos), disponivel em qualquer modo.
        """
        assets = assets_for_scan(scan)
        notes: list[str] = []
        events, _ = self.transcript(scan, after=0)
        for ev in events:
            if ev.get("kind") != "tool_call" or ev.get("tool") != "notes":
                continue
            raw = ev.get("args")
            if not isinstance(raw, str):
                continue
            try:
                parsed = json.loads(raw)
            except json.JSONDecodeError:
                continue
            note = parsed.get("note") or parsed.get("content") if isinstance(parsed, dict) else None
            if note:
                notes.append(str(note))
        return assets, notes

    def push_to_sysreptor(self, scan: ScanRun) -> tuple[str, int]:
        """Cria/reusa um projeto no SysReptor e sobe os findings do scan.

        Idempotente: um projeto por scan. O nome vem do ENGAJAMENTO + CLIENTE (nunca
        generico); o ``project_id`` fica gravado no scan, entao reenviar reusa o mesmo
        projeto e sobe so o delta de findings - nunca duplica projeto nem finding.
        """
        from anubis.report.sysreptor_client import SysReptorClient

        cfg = self._store.get_sysreptor_config()
        if cfg is None or not cfg.configured:
            raise RuntimeError("SysReptor nao configurado")
        findings = list(self.load_findings(scan))
        client = SysReptorClient(
            cfg.base_url, cfg.token, cfg.design_id, cfg.finding_template_id
        )
        # Reenvio: projeto ja existe -> so manda o delta, sem recriar nada.
        if scan.sysreptor_project_id:
            sent = client.push_findings(scan.sysreptor_project_id, findings)
            return client.project_url(scan.sysreptor_project_id), sent
        # 1o envio: cria o projeto nomeado pelo engajamento + cliente.
        eng = self._store.get_engagement(scan.engagement_id)
        name = _sysreptor_project_name(eng, scan)
        project_id = client.create_project(name)
        sent = client.push_findings(project_id, findings)
        scan.sysreptor_project_id = project_id
        scan.sysreptor_url = client.project_url(project_id)
        self._store.save_scan(scan)
        return scan.sysreptor_url, sent

    def request_interrupt(self, scan: ScanRun) -> None:
        """Pede a parada do scan entre turnos (o motor checa ``control.json``)."""
        path = self._scan_dir(scan) / "control.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({"interrupt": True}), encoding="utf-8")

    def send_message(self, scan: ScanRun, text: str, to: str = "master") -> None:
        """Injeta uma mensagem do operador no inbox roteado e a ecoa no console na hora.

        ``to``: ``master`` (orchestrator), ``todos``/``all``, ou o nome de um agente
        (ex.: ``recon-infra``). O echo garante que a mensagem aparece imediatamente,
        independentemente do estado do loop; a entrega e por cursor-por-leitor.
        """
        from datetime import UTC, datetime

        scan_dir = self._scan_dir(scan)
        scan_dir.mkdir(parents=True, exist_ok=True)
        with (scan_dir / "inbox.jsonl").open("a", encoding="utf-8") as handle:
            handle.write(json.dumps({"text": text, "to": to}, ensure_ascii=False) + "\n")
        # Echo imediato no transcript (aparece no console na hora, sob o agente destino).
        lane = to if to.lower() not in ("master", "all", "todos", "*", "") else "orchestrator"
        event = {
            "ts": datetime.now(UTC).isoformat(),
            "agent": lane,
            "kind": "analyst",
            "to": to,
            "text": text,
        }
        with (scan_dir / "transcript.jsonl").open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(event, ensure_ascii=False) + "\n")

    def list_artifacts(self, scan: ScanRun) -> dict[str, object]:
        """Artefatos do run: prints de PoC (evidence/) + flows do proxy de evidencia."""
        scan_dir = self._scan_dir(scan)
        shots: list[dict[str, object]] = []
        evidence = scan_dir / "evidence"
        if evidence.is_dir():
            for p in sorted(evidence.glob("*.png")):
                try:
                    shots.append({"name": p.name, "bytes": p.stat().st_size})
                except OSError:
                    continue
        proxy = scan_dir / "runs" / "proxy"
        flows_bytes = 0
        count = 0
        mitm = proxy / "flows.mitm"
        if mitm.exists():
            try:
                flows_bytes = mitm.stat().st_size
            except OSError:
                flows_bytes = 0
        jsonl = proxy / "flows.jsonl"
        if jsonl.exists():
            try:
                with jsonl.open(encoding="utf-8") as fh:
                    count = sum(1 for line in fh if line.strip())
            except OSError:
                count = 0
        return {"screenshots": shots, "flows": {"count": count, "bytes": flows_bytes}}

    def list_flows(self, scan: ScanRun) -> dict[str, object]:
        """Historico HTTP capturado pelo proxy de evidencia (lista + flag de detalhe)."""
        from anubis.portal.flows import list_flows

        proxy_dir = self._scan_dir(scan) / "runs" / "proxy"
        items, has_detail = list_flows(proxy_dir)
        return {"flows": items, "has_detail": has_detail}

    def flow_detail(self, scan: ScanRun, index: int) -> dict[str, object] | None:
        """Requisicao e resposta completas de um flow por indice (ou ``None``)."""
        from anubis.portal.flows import flow_detail

        proxy_dir = self._scan_dir(scan) / "runs" / "proxy"
        return flow_detail(proxy_dir, index)

    def artifact_file(self, scan: ScanRun, name: str) -> Path | None:
        """Caminho de um print de evidencia (anti path-traversal: so dentro de evidence/)."""
        evidence = (self._scan_dir(scan) / "evidence").resolve()
        try:
            path = (evidence / name).resolve()
        except (OSError, ValueError):
            return None
        if path.is_file() and (path == evidence or evidence in path.parents):
            return path
        return None


def _sysreptor_project_name(engagement: Engagement | None, scan: ScanRun) -> str:
    """Nome do projeto no SysReptor: ENGAJAMENTO + CLIENTE (nunca generico).

    Cai para alvo/id do scan so quando o engajamento sumiu (dado faltando).
    """
    if engagement is not None:
        base = (engagement.name or "").strip() or scan.target
        client = (engagement.roe.client or "").strip()
        if client:
            return f"{base} - {client} ({scan.target})"
        return f"{base} ({scan.target})"
    return f"ANUBIS - {scan.target} ({scan.id})"
