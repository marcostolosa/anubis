"""Persistencia do portal: um store JSON thread-safe.

Guarda usuarios, engajamentos e scans num unico ``portal.json`` com escrita
atomica (grava num temporario e faz ``os.replace``). Simples por design - o MVP
e single-tenant; o backend Postgres multi-tenant fica para depois.
"""

from __future__ import annotations

import os
import threading
import uuid
from pathlib import Path

from pydantic import BaseModel, Field

from anubis.portal.models import (
    CaidoConfig,
    Engagement,
    LLMConfig,
    ScanRun,
    ScanStatus,
    SysReptorConfig,
    User,
)


class _State(BaseModel):
    users: dict[str, User] = Field(default_factory=dict)
    engagements: dict[str, Engagement] = Field(default_factory=dict)
    scans: dict[str, ScanRun] = Field(default_factory=dict)
    llm_config: LLMConfig | None = None
    sysreptor_config: SysReptorConfig | None = None
    caido_config: CaidoConfig | None = None


class PortalStore:
    """Fachada thread-safe sobre o estado do portal, persistido em JSON."""

    def __init__(self, path: Path) -> None:
        self._path = Path(path)
        self._lock = threading.RLock()
        self._state = self._read()

    def _read(self) -> _State:
        if self._path.exists():
            return _State.model_validate_json(self._path.read_text(encoding="utf-8"))
        return _State()

    def _flush(self) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        payload = self._state.model_dump_json(indent=2)
        tmp = self._path.with_name(f"{self._path.name}.{uuid.uuid4().hex[:8]}.tmp")
        tmp.write_text(payload, encoding="utf-8")
        os.replace(tmp, self._path)

    # -- usuarios ----------------------------------------------------------
    def add_user(self, user: User) -> User:
        with self._lock:
            self._state.users[user.id] = user
            self._flush()
            return user

    def get_user(self, user_id: str) -> User | None:
        with self._lock:
            return self._state.users.get(user_id)

    def user_by_username(self, username: str) -> User | None:
        key = username.strip().lower()
        with self._lock:
            for user in self._state.users.values():
                if user.username.lower() == key:
                    return user
            return None

    def count_users(self) -> int:
        with self._lock:
            return len(self._state.users)

    # -- engajamentos ------------------------------------------------------
    def add_engagement(self, engagement: Engagement) -> Engagement:
        with self._lock:
            self._state.engagements[engagement.id] = engagement
            self._flush()
            return engagement

    def get_engagement(self, engagement_id: str) -> Engagement | None:
        with self._lock:
            return self._state.engagements.get(engagement_id)

    def delete_engagement(self, engagement_id: str) -> list[str]:
        """Remove o engajamento e seus scans. Devolve os ids de scan removidos."""
        with self._lock:
            self._state.engagements.pop(engagement_id, None)
            removed = [
                sid
                for sid, scan in self._state.scans.items()
                if scan.engagement_id == engagement_id
            ]
            for sid in removed:
                self._state.scans.pop(sid, None)
            self._flush()
            return removed

    def list_engagements(self) -> list[Engagement]:
        with self._lock:
            return sorted(
                self._state.engagements.values(),
                key=lambda e: e.created_at,
                reverse=True,
            )

    # -- scans -------------------------------------------------------------
    def add_scan(self, scan: ScanRun) -> ScanRun:
        with self._lock:
            self._state.scans[scan.id] = scan
            self._flush()
            return scan

    def get_scan(self, scan_id: str) -> ScanRun | None:
        with self._lock:
            return self._state.scans.get(scan_id)

    def save_scan(self, scan: ScanRun) -> ScanRun:
        """Persiste uma atualizacao de ``scan`` (dedupe por id)."""
        with self._lock:
            self._state.scans[scan.id] = scan
            self._flush()
            return scan

    def list_scans(self, engagement_id: str | None = None) -> list[ScanRun]:
        with self._lock:
            scans = list(self._state.scans.values())
            if engagement_id is not None:
                scans = [s for s in scans if s.engagement_id == engagement_id]
            return sorted(scans, key=lambda s: s.created_at, reverse=True)

    def reconcile_orphans(self) -> int:
        """Marca como FAILED os scans presos em RUNNING/QUEUED sem processo vivo.

        Chamado no boot do portal: um reinicio/queda mata o executor, entao qualquer
        scan ainda 'rodando' no estado e um orfao. Sem isto ele fica 'running' para
        sempre e o botao 'Continuar engajamento' (so em run finalizado) nunca aparece.
        """
        from datetime import UTC, datetime

        stuck = {ScanStatus.RUNNING, ScanStatus.QUEUED}
        count = 0
        with self._lock:
            for scan in self._state.scans.values():
                if scan.status in stuck:
                    scan.status = ScanStatus.FAILED
                    scan.refused_reason = (
                        "run interrompido (reinicio/queda do portal); "
                        "use Continuar engajamento para retomar"
                    )
                    if scan.finished_at is None:
                        scan.finished_at = datetime.now(UTC)
                    count += 1
            if count:
                self._flush()
        return count

    # -- config de LLM -----------------------------------------------------
    def get_llm_config(self) -> LLMConfig | None:
        with self._lock:
            return self._state.llm_config

    def set_llm_config(self, config: LLMConfig) -> LLMConfig:
        with self._lock:
            self._state.llm_config = config
            self._flush()
            return config

    # -- config do SysReptor -----------------------------------------------
    def get_sysreptor_config(self) -> SysReptorConfig | None:
        with self._lock:
            return self._state.sysreptor_config

    def set_sysreptor_config(self, config: SysReptorConfig) -> SysReptorConfig:
        with self._lock:
            self._state.sysreptor_config = config
            self._flush()
            return config

    def get_caido_config(self) -> CaidoConfig | None:
        with self._lock:
            return self._state.caido_config

    def set_caido_config(self, config: CaidoConfig) -> CaidoConfig:
        with self._lock:
            self._state.caido_config = config
            self._flush()
            return config
