"""Configuração do ANUBIS (env + arquivo).

Carregada via pydantic-settings. Prefixo de env: ``ANUBIS_`` (ex.: ``ANUBIS_LLM_MODEL``).
As chaves de provedor de LLM seguem a convenção do LiteLLM (ver anubis.llm.gateway).
"""

from __future__ import annotations

from pathlib import Path
from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

_ENV_FILE = ".env"


class LLMSettings(BaseSettings):
    """Camada ③ - gateway de LLM."""

    model_config = SettingsConfigDict(
        env_prefix="ANUBIS_LLM_",
        env_file=_ENV_FILE,
        env_file_encoding="utf-8",
        env_ignore_empty=True,
        extra="ignore",
    )

    backend: Literal["api", "codex", "claude"] = Field(
        "api",
        description=(
            "Origem da inferência: API via LiteLLM ou assinatura local via Codex/Claude Code."
        ),
    )

    model: str = Field(
        "anthropic/claude-opus-4-5",
        description="Modelo primário (sintaxe LiteLLM provider/model).",
    )
    fallback_models: list[str] = Field(
        default_factory=list, description="Modelos de fallback em ordem."
    )
    subscription_model: str | None = Field(
        None,
        description=(
            "Modelo opcional passado ao CLI de assinatura. Vazio usa o padrão da conta."
        ),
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

    model_config = SettingsConfigDict(
        env_prefix="ANUBIS_SANDBOX_",
        env_file=_ENV_FILE,
        env_file_encoding="utf-8",
        env_ignore_empty=True,
        extra="ignore",
    )

    image: str = Field("anubis/sandbox-kali:latest", description="Imagem Docker do sandbox.")
    network: str = Field("anubis-egress", description="Rede Docker dedicada aos scans.")
    auto_create_network: bool = Field(
        True, description="Criar a rede Docker dedicada quando ela ainda não existir."
    )
    network_internal: bool = Field(
        False,
        description=(
            "Criar a rede sem egress externo. Use true para labs totalmente internos; "
            "o target precisa ser alcançável nessa rede."
        ),
    )
    memory_limit: str = Field("2g", description="Limite de memória por sandbox Docker.")
    pids_limit: int = Field(512, ge=64, description="Limite de processos por sandbox.")
    ephemeral: bool = Field(True, description="Descartar o container ao fim do scan.")


class GuardSettings(BaseSettings):
    """Camada ⑥ - guarda-rails (ver anubis.guard)."""

    model_config = SettingsConfigDict(
        env_prefix="ANUBIS_GUARD_",
        env_file=_ENV_FILE,
        env_file_encoding="utf-8",
        env_ignore_empty=True,
        extra="ignore",
    )

    command_budget: int = Field(
        0, description="Teto de comandos de sandbox por scan (0 = sem teto)."
    )
    max_command_repeats: int = Field(
        3, description="Quantas vezes um comando idêntico pode rodar (0 = sem limite)."
    )
    max_commands: int = Field(
        0, description="Teto de comandos distintos/total no controle de ruído (0 = sem limite)."
    )


class Settings(BaseSettings):
    """Configuração raiz do ANUBIS."""

    model_config = SettingsConfigDict(
        env_prefix="ANUBIS_",
        env_nested_delimiter="__",
        env_file=_ENV_FILE,
        env_file_encoding="utf-8",
        env_ignore_empty=True,
        extra="ignore",
    )

    runs_dir: Path = Field(Path("anubis_runs"), description="Diretório de saída dos runs.")
    database_url: str = Field(
        "postgresql://anubis:anubis@localhost:5432/anubis", description="PostgreSQL."
    )
    require_authorization: bool = Field(
        True, description="Exigir escopo/RoE antes de qualquer scan."
    )
    target_gate: bool = Field(
        True,
        description=(
            "Barrar comando de shell cujo destino esteja fora do escopo/RoE "
            "(anubis.guard.target_gate). Desligue apenas em lab isolado."
        ),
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
    guard: GuardSettings = Field(default_factory=GuardSettings)


def load_settings() -> Settings:
    """Ponto único de carga da config."""
    return Settings()
