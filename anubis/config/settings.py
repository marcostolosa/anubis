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
    cheap_model: str | None = Field(
        None,
        description=(
            "Model tiering: modelo barato para papéis de baixo valor cognitivo (ex.: o "
            "REPORTER, que consolida findings). Vazio = usa o modelo principal em tudo."
        ),
    )
    api_base: str | None = Field(
        None, description="Base URL para provedor local/compatível (Ollama, LM Studio)."
    )
    token_budget: int = Field(
        0,
        description=(
            "Teto de tokens por scan. 0 = SEM limite (padrao): so vale se o usuario "
            "definir um valor positivo em ANUBIS_LLM_TOKEN_BUDGET."
        ),
    )
    turn_budget: int = Field(200, description="Teto de turnos por tarefa.")
    max_concurrency: int = Field(
        0,
        ge=0,
        description=(
            "Teto de chamadas de LLM simultaneas (backpressure). 0 = sem limite alem do "
            "pool de workers. Util no backend de assinatura, onde cada chamada e um "
            "subprocesso pesado (evita saturar o host) e contra rate-limit do provedor."
        ),
    )
    wall_clock_budget_s: int = Field(
        0,
        description=(
            "Teto de tempo de parede (segundos) por tarefa de agente. 0 = SEM limite "
            "(padrão). Defina um valor positivo para um deadline duro em runs autônomos "
            "longos - o agente para ao cruzá-lo mesmo sem finish."
        ),
    )


class SandboxSettings(BaseSettings):
    """Camada ④ - execução."""

    model_config = SettingsConfigDict(
        env_prefix="ANUBIS_SANDBOX_",
        env_file=_ENV_FILE,
        env_file_encoding="utf-8",
        env_ignore_empty=True,
        extra="ignore",
    )

    image: str = Field(
        "ghcr.io/marcostolosa/anubis-sandbox:latest",
        description="Imagem Docker do sandbox (baixada do GHCR no 1o run; build local opcional).",
    )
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
    pids_limit: int = Field(2048, ge=64, description="Limite de processos por sandbox.")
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
    max_command_near_repeats: int = Field(
        25,
        description=(
            "Quantas vezes um comando da MESMA forma (com os números mascarados) pode "
            "rodar antes de ser barrado como ciclo. Pega o loop que varia só um número "
            "para driblar max_command_repeats. 0 = sem limite."
        ),
    )
    max_commands: int = Field(
        0, description="Teto de comandos distintos/total no controle de ruído (0 = sem limite)."
    )


class ScanModeProfile(BaseModel):
    """Perfil de um modo de scan (quick | balanced | deep).

    Cada modo ajusta o teto de turnos e de comandos de sandbox e decide se o
    Graph of Agents (multi-agente) entra. ``quick`` e a superficie minima para CI
    (agente unico, rapido); ``balanced`` e ``deep`` ja sobem o time de agentes em
    paralelo - o Graph of Agents e a orquestracao padrao, so ``quick`` fica single.
    """

    turn_budget: int = Field(200, description="Teto de turnos por tarefa neste modo.")
    command_budget: int = Field(
        0, description="Teto de comandos de sandbox por scan (0 = sem teto)."
    )
    multi_agent: bool = Field(False, description="Ligar o Graph of Agents neste modo.")
    description: str = Field("", description="Descricao curta do modo (injetada no goal).")


#: Perfis padrao dos modos de scan. O Graph of Agents (multi-agente) e o padrao:
#: ``balanced`` e ``deep`` sobem o time; so ``quick`` roda agente unico (CI rapido).
DEFAULT_SCAN_MODES: dict[str, ScanModeProfile] = {
    "quick": ScanModeProfile(
        turn_budget=40,
        command_budget=25,
        multi_agent=False,
        description="superficie minima, poucos turnos, agente unico; ideal para gate de CI.",
    ),
    "balanced": ScanModeProfile(
        turn_budget=200,
        command_budget=0,
        multi_agent=True,
        description="varredura padrao com Graph of Agents (planner + workers).",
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
        "",
        description=(
            "URL do PostgreSQL. Sem credencial embutida: defina via ANUBIS_DATABASE_URL "
            "(ex.: postgresql://USER:SENHA@host:5432/db). Vazio = nao configurado."
        ),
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
    enable_proxy: bool = Field(
        True,
        description=(
            "Subir o proxy gravador de evidencia (mitmproxy). Captura todo o trafego "
            "e o expoe ao agente via a tool proxy_flows. Desligue com ANUBIS_ENABLE_PROXY=0."
        ),
    )
    proxy_route_sandbox: bool = Field(
        True,
        description=(
            "Rotear o trafego do sandbox pelo proxy de evidencia (HTTP(S)_PROXY + CA "
            "confiavel). Desligue se o alvo quebrar com proxy/MITM."
        ),
    )
    proxy_host: str = Field(
        "host.docker.internal",
        description=(
            "Host pelo qual o sandbox alcanca o proxy de evidencia. host.docker.internal "
            "quando o portal roda no host; o nome do servico (ex.: portal) no compose."
        ),
    )
    tool_rag: bool = Field(
        False,
        description=(
            "Tool-RAG: podar o toolset do agente por relevancia a tarefa (mantem as tools "
            "de controle). Util quando o catalogo cresce (muitas tools de MCP)."
        ),
    )
    tool_rag_topk: int = Field(
        12, ge=1, le=100, description="Tools nao-core mantidas pelo Tool-RAG."
    )
    multi_agent: bool = Field(
        False,
        description="Ligar o Graph of Agents (planner + workers). Auto no modo deep.",
    )
    agent_workers: int = Field(
        6, description="Máximo de agentes especializados em paralelo (Graph of Agents)."
    )
    max_agents: int = Field(
        64,
        ge=1,
        description=(
            "Teto de agentes criados por scan (anti fork-bomb logico: um worker pode "
            "criar tarefas que viram workers). Diferente de agent_workers (paralelismo)."
        ),
    )
    max_delegation_depth: int = Field(
        5,
        ge=1,
        description=(
            "Profundidade maxima da cadeia de delegacao (anti fork-bomb por RECURSAO): a "
            "raiz (orchestrator) e 0 e cada sub-agente nasce em pai+1. Complementa "
            "max_agents, que limita a CONTAGEM total, nao a profundidade da cadeia."
        ),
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
