"""Modelos de dominio do portal (persistidos via ``store`` em JSON).

Tudo pydantic, para serializar/validar sem camada ORM. A RoE espelha
``anubis.guard.scope.Scope`` (client, in_scope, out_of_scope, window, timezone,
authorized_by) e e convertida para um arquivo de escopo que o motor revalida.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from enum import StrEnum

from pydantic import BaseModel, Field


def _now() -> datetime:
    return datetime.now(UTC)


def _rid(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex[:12]}"


class Role(StrEnum):
    """Papel do usuario no portal."""

    CONSULTOR = "consultor"
    ADMIN = "admin"


class ScanStatus(StrEnum):
    """Ciclo de vida de um scan disparado pelo portal."""

    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    REFUSED = "refused"


class ScanMode(StrEnum):
    QUICK = "quick"
    BALANCED = "balanced"
    DEEP = "deep"


class LLMProvider(StrEnum):
    """Provedor de LLM escolhido no portal.

    Os quatro primeiros usam o backend ``api`` (LiteLLM com uma API key); ``local``
    e um endpoint OpenAI-compativel (Ollama/LM Studio) via ``api_base``; ``codex`` e
    ``claude`` usam o login local de assinatura (sem key, sem API externa).
    """

    OPENROUTER = "openrouter"
    ANTHROPIC = "anthropic"
    OPENAI = "openai"
    GOOGLE = "google"
    LOCAL = "local"
    CODEX = "codex"
    CLAUDE = "claude"


class LLMConfig(BaseModel):
    """Config de LLM do portal, persistida no store.

    ``api_key`` fica gravada apenas no estado local do portal e NUNCA e devolvida
    pela API (ver ``LLMConfigOut``); e injetada na env do provedor so no disparo do
    scan. ``model`` e o id do modelo (ex ``deepseek/deepseek-chat`` para OpenRouter,
    ou o subscription_model para codex/claude).
    """

    provider: LLMProvider = LLMProvider.OPENROUTER
    model: str = ""
    fallback_models: list[str] = Field(default_factory=list)
    api_base: str | None = None
    api_key: str | None = None
    language: str = "pt-BR"
    configured: bool = False
    updated_at: datetime | None = None


class User(BaseModel):
    """Consultor ou admin do portal (uma unica organizacao no MVP)."""

    id: str = Field(default_factory=lambda: _rid("usr"))
    username: str
    password_hash: str
    role: Role = Role.CONSULTOR
    created_at: datetime = Field(default_factory=_now)


class RoE(BaseModel):
    """Regras de engajamento - espelho de ``anubis.guard.scope.Scope``."""

    client: str = ""
    in_scope: list[str] = Field(default_factory=list)
    out_of_scope: list[str] = Field(default_factory=list)
    window: str | None = None
    timezone: str = "UTC"
    authorized_by: str | None = None


class Engagement(BaseModel):
    """Engajamento: um cliente e sua RoE, base de todos os scans."""

    id: str = Field(default_factory=lambda: _rid("eng"))
    name: str
    roe: RoE
    created_by: str
    created_at: datetime = Field(default_factory=_now)


class ScanRun(BaseModel):
    """Um scan disparado num engajamento."""

    id: str = Field(default_factory=lambda: _rid("scan"))
    engagement_id: str
    target: str
    scan_mode: ScanMode = ScanMode.BALANCED
    status: ScanStatus = ScanStatus.QUEUED
    exit_code: int | None = None
    refused_reason: str | None = None
    turns: int = 0
    finding_count: int = 0
    run_dir: str | None = None
    created_by: str
    created_at: datetime = Field(default_factory=_now)
    started_at: datetime | None = None
    finished_at: datetime | None = None
