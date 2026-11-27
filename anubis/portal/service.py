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
from anubis.graph.models import Finding
from anubis.portal.config import PortalSettings
from anubis.portal.graphview import GraphView, view_for_scan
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
            )
            result = self._runner(request, settings)
        except Exception as exc:  # noqa: BLE001 - erro inesperado vira FAILED, nao derruba o worker
            scan.status = ScanStatus.FAILED
            scan.refused_reason = f"erro no portal: {exc}"
            scan.finished_at = _now()
            self._store.save_scan(scan)
            return

        self._finalize(scan, result)

    def _finalize(self, scan: ScanRun, result: ScanResult) -> None:
        scan.exit_code = result.exit_code
        scan.turns = result.turns
        scan.finding_count = len(result.findings)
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
        """Recarrega os findings persistidos do scan (ordem do motor)."""
        path = self._findings_path(scan)
        if not path.exists():
            return []
        raw = json.loads(path.read_text(encoding="utf-8"))
        return [Finding.model_validate(item) for item in raw]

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

    def request_interrupt(self, scan: ScanRun) -> None:
        """Pede a parada do scan entre turnos (o motor checa ``control.json``)."""
        path = self._scan_dir(scan) / "control.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({"interrupt": True}), encoding="utf-8")

    def send_message(self, scan: ScanRun, text: str) -> None:
        """Injeta uma mensagem do analista no agente (drenada no proximo turno)."""
        path = self._scan_dir(scan) / "inbox.jsonl"
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps({"text": text}, ensure_ascii=False) + "\n")
