"""DTOs de entrada e saida da API do portal (pydantic)."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field

from anubis.portal.models import LLMProvider, RoE, Role, ScanMode


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=120)
    password: str = Field(min_length=1, max_length=1024)


class RegisterRequest(BaseModel):
    username: str = Field(min_length=3, max_length=120)
    password: str = Field(min_length=8, max_length=1024)
    role: Role = Role.CONSULTOR


class UserOut(BaseModel):
    id: str
    username: str
    role: Role
    created_at: datetime


class TokenResponse(BaseModel):
    token: str
    user: UserOut


class RoEIn(BaseModel):
    client: str = Field(min_length=1, max_length=200)
    in_scope: list[str] = Field(min_length=1)
    out_of_scope: list[str] = Field(default_factory=list)
    window: str | None = None
    timezone: str = "UTC"
    authorized_by: str = Field(min_length=1, max_length=200)

    def to_roe(self) -> RoE:
        return RoE(
            client=self.client.strip(),
            in_scope=[s.strip() for s in self.in_scope if s.strip()],
            out_of_scope=[s.strip() for s in self.out_of_scope if s.strip()],
            window=self.window.strip() if self.window else None,
            timezone=self.timezone.strip() or "UTC",
            authorized_by=self.authorized_by.strip(),
        )


class EngagementIn(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    roe: RoEIn


class ScanIn(BaseModel):
    target: str = Field(min_length=1, max_length=2048)
    scan_mode: ScanMode = ScanMode.BALANCED


class FindingOut(BaseModel):
    id: str
    title: str
    severity: str
    cvss: float | None = None
    owasp: str | None = None
    status: str
    description: str = ""
    poc: str = ""


class LLMConfigIn(BaseModel):
    """Entrada ao salvar/testar a config de LLM.

    ``api_key`` vazio no PUT mantem a key ja guardada (nao apaga). O cliente nunca
    recebe a key de volta - so o flag ``api_key_set`` em :class:`LLMConfigOut`.
    """

    provider: LLMProvider = LLMProvider.OPENROUTER
    model: str = Field("", max_length=200)
    fallback_models: list[str] = Field(default_factory=list, max_length=10)
    api_base: str | None = Field(None, max_length=500)
    api_key: str | None = Field(None, max_length=4096)
    language: str = Field("pt-BR", max_length=20)


class LLMConfigOut(BaseModel):
    """Status da config de LLM, sem jamais expor a API key."""

    provider: LLMProvider
    model: str
    fallback_models: list[str]
    api_base: str | None
    language: str
    configured: bool
    api_key_set: bool
    updated_at: datetime | None


class LLMTestResult(BaseModel):
    ok: bool
    message: str


class TranscriptOut(BaseModel):
    """Lote de eventos do console ao vivo + cursor para a proxima leitura."""

    events: list[dict[str, Any]]
    cursor: int


class MessageIn(BaseModel):
    """Mensagem do analista injetada no agente durante o run."""

    text: str = Field(min_length=1, max_length=4000)
