"""Configuração do ANUBIS (env + arquivo).

Carregada via pydantic-settings. Prefixo de env: ``ANUBIS_`` (ex.: ``ANUBIS_LLM_MODEL``).
As chaves de provedor de LLM seguem a convenção do LiteLLM (ver anubis.llm.gateway).
"""

from __future__ import annotations

from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class LLMSettings(BaseSettings):
    """Camada ③ - gateway de LLM."""

    model_config = SettingsConfigDict(env_prefix="ANUBIS_LLM_")

    model: str = Field(
        "anthropic/claude-opus-4-5",
        description="Modelo primário (sintaxe LiteLLM provider/model).",
    )
    fallback_models: list[str] = Field(
        default_factory=list, description="Modelos de fallback em ordem."
    )
    api_base: str | None = Field(
        None, description="Base URL para provedor local/compatível (Ollama, LM Studio)."
    )
    token_budget: int = Field(
        2_000_000, description="Teto de tokens por scan (budget - ver anubis.guard)."
    )
    turn_budget: int = Field(200, description="Teto de turnos por tarefa.")


class SandboxSettings(BaseSettings):
    """Camada ④ - execução."""

    model_config = SettingsConfigDict(env_prefix="ANUBIS_SANDBOX_")

    image: str = Field("anubis/sandbox-kali:latest", description="Imagem Docker do sandbox.")
    network: str = Field("anubis-egress", description="Rede Docker com egress controlado.")
    ephemeral: bool = Field(True, description="Descartar o container ao fim do scan.")


class Settings(BaseSettings):
    """Configuração raiz do ANUBIS."""

    model_config = SettingsConfigDict(env_prefix="ANUBIS_", env_nested_delimiter="__")

    runs_dir: Path = Field(Path("anubis_runs"), description="Diretório de saída dos runs.")
    database_url: str = Field(
        "postgresql://anubis:anubis@localhost:5432/anubis", description="PostgreSQL."
    )
    require_authorization: bool = Field(
        True, description="Exigir escopo/RoE antes de qualquer scan."
    )
    enable_proxy: bool = Field(False, description="Subir o proxy gravador de evidência (fase 5).")
    multi_agent: bool = Field(
        False,
        description="Ligar o Graph of Agents (planner + workers). Auto no modo deep.",
    )
    agent_workers: int = Field(
        4, description="Máximo de agentes especializados em paralelo (Graph of Agents)."
    )

    llm: LLMSettings = Field(default_factory=LLMSettings)
    sandbox: SandboxSettings = Field(default_factory=SandboxSettings)


def load_settings() -> Settings:
    """Ponto único de carga da config."""
    return Settings()
