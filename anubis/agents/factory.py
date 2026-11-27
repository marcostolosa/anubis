"""Factory de agentes (camada ②) - Graph of Agents.

Monta cada agente com seu system prompt (anubis/agents/prompts) e o subconjunto
de tools do seu papel, ligado ao :class:`~anubis.llm.gateway.LLMGateway`.

Na **fase 1** rodamos um único agente (``orchestrator`` agindo sozinho) com um
loop agêntico nativo dirigido pelo gateway (ver ``anubis.core.runner``) - assim os
budgets e o failover do pool ficam centralizados no gateway. O ``build_agent``
produz a representação canônica do agente (prompt + tools resolvidas + schemas de
tool-call). A construção de um ``Agent`` do **openai-agents SDK** (para o paralelismo
do Graph of Agents na fase 2) é oferecida por :func:`build_openai_agent`, com import
preguiçoso para não acoplar a fase 1 ao SDK.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape

import anubis.tools.builtin  # noqa: F401 - registra as tools builtin no catálogo
from anubis.agents.roles import Role
from anubis.llm.gateway import LLMGateway
from anubis.tools.base import Tool, get_tool

_PROMPTS_DIR = Path(__file__).parent / "prompts"
_ROLES_DIR = _PROMPTS_DIR / "roles"

#: Tools do agente único da fase 1 (orchestrator agindo sozinho).
#: Inclui ``load_skill`` para que mesmo no modo single-agent (quick/balanced) o
#: agente possa carregar playbooks conforme o que surge no teste.
PHASE1_TOOLS: tuple[str, ...] = ("thinking", "notes", "load_skill", "shell", "finish")

#: Descrição curta de cada papel (injetada no system prompt).
ROLE_DESCRIPTIONS: dict[Role, str] = {
    Role.ORCHESTRATOR: (
        "Planeja e executa a varredura sozinho nesta fase: raciocina, roda comandos "
        "no sandbox, anota fatos e encerra provando os findings encontrados."
    ),
    Role.RECON: "Enumera a superfície de ataque (hosts, serviços, endpoints, params).",
    Role.EXPLOIT: "Valida e explora vulnerabilidades com PoC e evidência.",
    Role.POST_EXPLOIT: "Pós-exploração dentro do escopo autorizado.",
    Role.REPORTER: "Consolida findings em relatório com CVSS/OWASP.",
    Role.RETESTER: "Revalida findings (reproducible / fixed / cannot-confirm).",
}

#: Schemas de tool-call (estilo OpenAI) das tools da fase 1.
_TOOL_SCHEMAS: dict[str, dict[str, Any]] = {
    "thinking": {
        "type": "object",
        "properties": {"thought": {"type": "string", "description": "O passo de raciocínio."}},
        "required": ["thought"],
    },
    "notes": {
        "type": "object",
        "properties": {"note": {"type": "string", "description": "Fato/observação a registrar."}},
        "required": ["note"],
    },
    "shell": {
        "type": "object",
        "properties": {
            "command": {"type": "string", "description": "Comando a rodar no sandbox Kali."},
            "timeout": {"type": "integer", "description": "Timeout em segundos.", "default": 120},
        },
        "required": ["command"],
    },
    "finish": {
        "type": "object",
        "properties": {
            "summary": {"type": "string", "description": "Resumo do resultado da tarefa."},
            "findings": {
                "type": "array",
                "description": "Findings provados (title, severity, cvss, owasp, description).",
                "items": {"type": "object"},
            },
        },
        "required": ["summary"],
    },
    "agent_finish": {
        "type": "object",
        "properties": {
            "summary": {"type": "string", "description": "Resumo do trabalho deste agente."},
            "outcome": {
                "type": "string",
                "description": "Resultado: success | failure | inconclusive.",
                "default": "success",
            },
            "findings": {
                "type": "array",
                "description": "Findings provados (title, severity, cvss, owasp, description).",
                "items": {"type": "object"},
            },
        },
        "required": ["summary"],
    },
    "load_skill": {
        "type": "object",
        "properties": {
            "name": {
                "type": "string",
                "description": "Nome (kebab-case) da skill a carregar, ex.: owasp-top-10-testing.",
            },
        },
        "required": ["name"],
    },
    "agents_graph": {
        "type": "object",
        "properties": {
            "operation": {
                "type": "string",
                "description": (
                    "create_agent | send_message_to_agent | wait_for_agents | "
                    "stop_agent | view_agent_graph | agent_finish."
                ),
            },
            "role": {
                "type": "string",
                "description": "Papel do agente a criar: recon | exploit | post_exploit.",
            },
            "task": {"type": "string", "description": "Tarefa (intent) a atribuir ao agente."},
            "name": {"type": "string", "description": "Nome do agente alvo (mensagem/parada)."},
            "message": {"type": "string", "description": "Mensagem de coordenacao."},
            "names": {
                "type": "array",
                "description": "Nomes a aguardar em wait_for_agents (vazio = todos).",
                "items": {"type": "string"},
            },
            "summary": {"type": "string", "description": "Resumo (agent_finish)."},
            "outcome": {"type": "string", "description": "success | failure | inconclusive."},
            "findings": {
                "type": "array",
                "description": "Findings provados (agent_finish).",
                "items": {"type": "object"},
            },
        },
        "required": ["operation"],
    },
    "graph_tools": {
        "type": "object",
        "properties": {
            "operation": {
                "type": "string",
                "description": (
                    "add_asset | add_edge | add_intent | record_result | "
                    "mark_coverage | get_coverage | view."
                ),
            },
            "kind": {
                "type": "string",
                "description": "Tipo do asset: host|service|endpoint|param|credential|finding.",
            },
            "value": {"type": "string", "description": "Valor do asset (add_asset)."},
            "source": {"type": "string", "description": "Asset de origem (add_edge)."},
            "target": {"type": "string", "description": "Asset de destino (add_edge) ou alvo."},
            "relation": {"type": "string", "description": "Relacao da aresta (add_edge)."},
            "role": {"type": "string", "description": "Papel do intent (add_intent)."},
            "objective": {"type": "string", "description": "Objetivo do intent (add_intent)."},
            "intent_id": {"type": "string", "description": "Intent associado (record_result)."},
            "summary": {"type": "string", "description": "Resumo do resultado (record_result)."},
            "outcome": {"type": "string", "description": "success | failure | inconclusive."},
            "asset_ids": {
                "type": "array",
                "description": "Assets descobertos (record_result).",
                "items": {"type": "string"},
            },
            "finding_ids": {
                "type": "array",
                "description": "Findings provados (record_result).",
                "items": {"type": "string"},
            },
            "key": {"type": "string", "description": "Chave da cobertura (mark_coverage)."},
            "category": {"type": "string", "description": "Categoria da cobertura."},
            "note": {"type": "string", "description": "Nota da cobertura."},
            "covered": {
                "type": "boolean",
                "description": "Marcar como coberto (mark_coverage).",
                "default": True,
            },
        },
        "required": ["operation"],
    },
}


@dataclass
class Agent:
    """Representação canônica de um agente do ANUBIS (fase 1)."""

    name: str
    role: Role
    instructions: str
    tools: dict[str, Tool]
    gateway: LLMGateway
    tool_schemas: list[dict[str, Any]] = field(default_factory=list)

    def openai_tools(self) -> list[dict[str, Any]]:
        """Tool-schemas no formato esperado por ``litellm.completion(tools=...)``."""
        return [
            {
                "type": "function",
                "function": {
                    "name": schema["name"],
                    "description": self.tools[schema["name"]].description,
                    "parameters": schema["parameters"],
                },
            }
            for schema in self.tool_schemas
        ]


def _render_role_prompt(env: Environment, role: Role, context: dict[str, Any]) -> str:
    """Renderiza ``prompts/roles/<role>.jinja`` se existir.

    O fragmento de papel é opcional: sem arquivo, o agente usa apenas a
    descrição curta de :data:`ROLE_DESCRIPTIONS`. Quando existe, ele é o
    playbook do papel (ex.: ``orchestrator`` não toca o alvo, só despacha).
    """
    template_path = _ROLES_DIR / f"{role.value}.jinja"
    if not template_path.is_file():
        return ""
    return env.get_template(f"roles/{role.value}.jinja").render(**context).strip()


def _render_system_prompt(
    role: Role,
    scope_text: str,
    tool_names: list[str],
    authorized_targets: list[dict[str, Any]] | None = None,
    mcp_connections: list[str] | None = None,
) -> str:
    env = Environment(
        loader=FileSystemLoader(str(_PROMPTS_DIR)),
        autoescape=select_autoescape(enabled_extensions=()),
        trim_blocks=True,
        lstrip_blocks=True,
    )
    context: dict[str, Any] = {
        "role": role.value,
        "scope": scope_text,
        "role_description": ROLE_DESCRIPTIONS.get(role, role.value),
        "tools": tool_names,
        "authorized_targets": authorized_targets or [],
        "mcp_connections": mcp_connections or [],
    }
    context["role_prompt"] = _render_role_prompt(env, role, context)
    template = env.get_template("system_prompt.jinja")
    return template.render(**context)


def build_agent(
    role: Role,
    gateway: LLMGateway,
    scope_text: str = "(escopo não informado)",
    tool_names: tuple[str, ...] = PHASE1_TOOLS,
    mcp_connections: list[str] | None = None,
) -> Agent:
    """Constrói o agente da fase 1 para o papel dado.

    - renderiza o system prompt (Jinja) com papel + escopo + tools;
    - resolve ``tool_names`` em callables registrados (anubis.tools);
    - liga o gateway como backend de LLM.
    """
    tools = {name: get_tool(name) for name in tool_names}
    instructions = _render_system_prompt(
        role, scope_text, list(tool_names), mcp_connections=mcp_connections
    )
    return Agent(
        name=role.value,
        role=role,
        instructions=instructions,
        tools=tools,
        gateway=gateway,
        tool_schemas=[
            {"name": name, "parameters": _schema_for(name, tools[name])} for name in tool_names
        ],
    )


#: Schema mínimo para uma tool sem schema conhecido (aceita qualquer objeto).
_FALLBACK_SCHEMA: dict[str, Any] = {"type": "object", "properties": {}}


def _schema_for(name: str, tool: Tool) -> dict[str, Any]:
    """Resolve o schema de parâmetros de uma tool.

    Prioriza o catálogo estático da fase 1 (:data:`_TOOL_SCHEMAS`); se a tool foi
    registrada em runtime com schema próprio (ex.: tools remotas de MCP), usa-o.
    """
    static = _TOOL_SCHEMAS.get(name)
    if static is not None:
        return static
    if tool.schema is not None:
        return tool.schema
    return _FALLBACK_SCHEMA


def build_openai_agent(agent: Agent) -> Any:  # pragma: no cover - usado na fase 2
    """Converte o :class:`Agent` num ``Agent`` do openai-agents SDK (fase 2).

    Import preguiçoso: só acopla o SDK quando o Graph of Agents for ligado. Usa o
    ``LitellmModel`` para respeitar a escolha de provedor/modelo do gateway.
    """
    from agents import Agent as OpenAIAgent
    from agents.extensions.models.litellm_model import LitellmModel

    model = LitellmModel(model=agent.gateway.settings.model)
    return OpenAIAgent(name=agent.name, instructions=agent.instructions, model=model)
