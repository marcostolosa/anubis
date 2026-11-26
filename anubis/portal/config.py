"""Configuracao do Portal do Consultor (env + arquivo).

Prefixo de env: ``ANUBIS_PORTAL_`` (ex.: ``ANUBIS_PORTAL_SECRET_KEY``). Herda o
padrao do projeto: pydantic-settings, ``.env`` opcional, campos vazios ignorados.
"""

from __future__ import annotations

import secrets
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class PortalSettings(BaseSettings):
    """Config da camada de interface web."""

    model_config = SettingsConfigDict(
        env_prefix="ANUBIS_PORTAL_",
        env_file=".env",
        env_file_encoding="utf-8",
        env_ignore_empty=True,
        extra="ignore",
    )

    #: Diretorio de estado do portal (usuarios, engajamentos, scans, evidencias).
    data_dir: Path = Field(Path("anubis_portal_data"))
    #: Chave para assinar os tokens de sessao. Em producao, defina via env fixa;
    #: um valor efemero invalida sessoes a cada reinicio.
    secret_key: str = Field(default_factory=lambda: secrets.token_urlsafe(48))
    #: Validade do token de sessao, em segundos (padrao 12h).
    session_max_age: int = Field(43_200, gt=0)
    #: Raiz do build do frontend (dist do Vite). Servido quando existir.
    frontend_dist: Path = Field(Path(__file__).resolve().parent / "frontend" / "dist")
    #: Origens permitidas para CORS em dev (frontend Vite em :5173). Vazio = same-origin.
    cors_origins: list[str] = Field(default_factory=list)
    #: Maximo de scans simultaneos em background.
    max_concurrent_scans: int = Field(2, ge=1, le=16)


def load_portal_settings() -> PortalSettings:
    """Ponto unico de carga da config do portal."""
    return PortalSettings()
