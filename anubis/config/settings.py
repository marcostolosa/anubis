"""Configuração do ANUBIS (env + arquivo).

Carregada via pydantic-settings. Prefixo de env: ``ANUBIS_`` (ex.: ``ANUBIS_LLM_MODEL``).
As chaves de provedor de LLM seguem a convenção do LiteLLM (ver anubis.llm.gateway).
"""

from __future__ import annotations

from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field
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


class ScanModeProfile(BaseModel):
    """Perfil de um modo de scan (quick | balanced | deep).

    Cada modo ajusta o teto de turnos e de comandos de sandbox e decide se o
    Graph of Agents (multi-agente) entra. ``quick`` e a superficie minima para CI,
    ``balanced`` e o padrao historico e ``deep`` liga o multi-agente.
    """

    turn_budget: int = Field(200, description="Teto de turnos por tarefa neste modo.")
    command_budget: int = Field(
        0, description="Teto de comandos de sandbox por scan (0 = sem teto)."
    )
    multi_agent: bool = Field(False, description="Ligar o Graph of Agents neste modo.")
    description: str = Field("", description="Descricao curta do modo (injetada no goal).")


#: Perfis padrao dos modos de scan. ``balanced`` reproduz o comportamento historico.
DEFAULT_SCAN_MODES: dict[str, ScanModeProfile] = {
    "quick": ScanModeProfile(
        turn_budget=40,
        command_budget=25,
        multi_agent=False,
        description="superficie minima, poucos turnos; ideal para gate de CI.",
    ),
    "balanced": ScanModeProfile(
        turn_budget=200,
        command_budget=0,
        multi_agent=False,
        description="varredura padrao, agente unico.",
    ),
    "deep": ScanModeProfile(
        turn_budget=300,
        command_budget=0,
        multi_agent=True,
        description="varredura profunda com Graph of Agents (planner + workers).",
    ),
}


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
    language: str = Field(
        "pt-BR",
        description="Idioma em que os agentes raciocinam e se comunicam (padrão pt-BR).",
    )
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
    scan_modes: dict[str, ScanModeProfile] = Field(
        default_factory=lambda: {k: v.model_copy() for k, v in DEFAULT_SCAN_MODES.items()},
        description="Perfis por modo de scan (quick | balanced | deep).",
    )
    mcp_config_path: Path = Field(
        Path("~/.anubis/mcp-servers.json").expanduser(),
        description="Arquivo de servidores MCP externos (cliente MCP, fase 6).",
    )
    mcp_allowed_servers: list[str] = Field(
        default_factory=list,
        description="Allowlist de servidores MCP; vazia recusa todos por padrão.",
    )
    mcp_connect_timeout: float = Field(15.0, gt=0, le=120)
    mcp_call_timeout: float = Field(60.0, gt=0, le=600)
    mcp_max_output_bytes: int = Field(262_144, ge=1024, le=10_485_760)

    llm: LLMSettings = Field(default_factory=LLMSettings)
    sandbox: SandboxSettings = Field(default_factory=SandboxSettings)
    guard: GuardSettings = Field(default_factory=GuardSettings)


def load_settings() -> Settings:
    """Ponto único de carga da config."""
    return Settings()


def apply_scan_mode(settings: Settings, mode: str) -> Settings:
    """Devolve uma cópia de ``settings`` com os budgets/turnos do modo aplicados.

    Modo desconhecido deixa ``settings`` intacto. ``multi_agent`` do modo é um OR
    com o já configurado (``--multi``/env não são desligados por um modo).
    """
    profile = settings.scan_modes.get(mode)
    if profile is None:
        return settings
    return settings.model_copy(
        update={
            "multi_agent": settings.multi_agent or profile.multi_agent,
            "llm": settings.llm.model_copy(update={"turn_budget": profile.turn_budget}),
            "guard": settings.guard.model_copy(
                update={"command_budget": profile.command_budget}
            ),
        }
    )
