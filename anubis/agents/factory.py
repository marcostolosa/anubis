"""Factory de agentes (camada ②) - Graph of Agents.

Monta cada agente com seu system prompt (anubis/agents/prompts) e o subconjunto
de tools do seu papel, ligado ao :class:`~anubis.llm.gateway.LLMGateway`.

O ``build_agent`` produz a representação canônica do agente (prompt + tools
resolvidas + schemas de tool-call) e serve aos dois modos de orquestração, ambos
sobre o loop agêntico nativo dirigido pelo gateway (ver ``anubis.core.runner``),
que centraliza budgets e failover do pool:

- **single-agent (``quick``):** um único ``orchestrator`` roda o loop sozinho.
- **Graph of Agents (``balanced``/``deep``, padrão):** o ``orchestrator`` vira
  planner e despacha workers especializados em paralelo no
  :class:`~anubis.core.orchestration.AgentRuntime`, cada um com seu ``build_agent``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape

import anubis.tools.builtin  # noqa: F401 - registra as tools builtin no catálogo
from anubis.agents.roles import CHEAP_ROLES, Role
from anubis.llm.gateway import LLMGateway
from anubis.tools.base import Tool, get_tool

_PROMPTS_DIR = Path(__file__).parent / "prompts"
_ROLES_DIR = _PROMPTS_DIR / "roles"

#: Tools do agente único da fase 1 (orchestrator agindo sozinho).
#: Inclui ``load_skill`` para que mesmo no modo single-agent (quick/balanced) o
#: agente possa carregar playbooks conforme o que surge no teste.
PHASE1_TOOLS: tuple[str, ...] = (
    "thinking", "notes", "load_skill", "shell", "read_output", "proxy_flows", "screenshot",
    "recall", "ask_operator", "finish",
)

#: Descrição curta de cada papel (injetada no system prompt).
ROLE_DESCRIPTIONS: dict[Role, str] = {
    Role.ORCHESTRATOR: (
        "Planeja e executa a varredura sozinho nesta fase: raciocina, roda comandos "
        "no sandbox, anota fatos e encerra provando os findings encontrados."
    ),
    Role.PLANNER: (
        "Gerente de estrategia (red team/pentest/bug bounty): monta o plano de "
        "tarefas mais eficaz para o master despachar. Nao toca o alvo."
    ),
    Role.RESEARCHER: (
        "Gerente de pesquisa (OSINT): levanta o que nao esta mapeado (tecnologias, "
        "versoes, CVEs, pegada) na fonte mais confiavel e entrega ao planejador."
    ),
    Role.RECON: "Enumera a superfície de ataque (hosts, serviços, endpoints, params).",
    Role.EXPLOIT: "Valida e explora vulnerabilidades com PoC e evidência.",
    Role.POST_EXPLOIT: "Pós-exploração dentro do escopo autorizado.",
    Role.REPORTER: "Consolida findings em relatório com CVSS/OWASP.",
    Role.RETESTER: "Revalida findings (reproducible / fixed / cannot-confirm).",
}

#: Schema de um achado PROVADO - espelha 1:1 o design do relatorio/SysReptor, para o
#: finding ja nascer COMPLETO e exportar sem retrabalho. Compartilhado por
#: finish/agent_finish/agents_graph.
_FINDING_ITEM_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "title": {"type": "string", "description": "Titulo claro e especifico do achado."},
        "severity": {"type": "string", "description": "critical | high | medium | low | info."},
        "custom_id": {
            "type": "string",
            "description": "Identificador fixo opcional (ex.: C01); vazio = auto no relatorio.",
        },
        "cwe": {"type": "string", "description": "CWE no formato CWE-<n>, ex.: CWE-611."},
        "cve": {
            "type": "array",
            "items": {"type": "string"},
            "description": "CVEs aplicaveis (CVE-AAAA-NNNN), se houver.",
        },
        "cvss": {"type": "number", "description": "Nota CVSS 0-10."},
        "cvss_vector": {
            "type": "string",
            "description": "Vetor CVSS, ex.: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N.",
        },
        "owasp": {"type": "string", "description": "Categoria OWASP, ex.: A05:2021."},
        "affected_components": {
            "type": "array",
            "items": {"type": "string"},
            "description": "OBRIGATORIO. Recurso afetado (URL/host/endpoint/arquivo), um por item.",
        },
        "description": {
            "type": "string",
            "description": "OBRIGATORIO. Descricao tecnica da vulnerabilidade (markdown).",
        },
        "impact": {"type": "string", "description": "Impacto de negocio/tecnico se explorado."},
        "poc": {
            "type": "string",
            "description": "Passos de reproducao: comandos que PROVAM o achado (markdown).",
        },
        "evidence": {
            "type": "string",
            "description": "Evidencias: saidas, requisicoes e respostas em blocos de codigo (```).",
        },
        "recommendation": {
            "type": "string",
            "description": "OBRIGATORIO. Como corrigir (markdown).",
        },
        "references": {
            "type": "array",
            "items": {"type": "string"},
            "description": "Referencias no formato 'Titulo: URL'.",
        },
    },
    "required": [
        "title", "severity", "affected_components", "description", "poc", "recommendation",
    ],
}

#: Descricao do array de findings (reforca que o achado vai COMPLETO, no formato do relatorio).
_FINDINGS_DESC = (
    "Findings PROVADOS e COMPLETOS, ja no formato do relatorio: title, severity, cwe, "
    "cvss/cvss_vector, affected_components (recurso afetado), description, impact, poc "
    "(reproducao), evidence (evidencias), recommendation, references."
)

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
            "command": {"type": "string", "description": "Comando a rodar no sandbox."},
            "timeout": {
                "type": "integer",
                "description": "Timeout em segundos (suba para downloads/varreduras grandes).",
                "default": 300,
            },
        },
        "required": ["command"],
    },
    "finish": {
        "type": "object",
        "properties": {
            "summary": {"type": "string", "description": "Resumo do resultado da tarefa."},
            "findings": {
                "type": "array",
                "description": _FINDINGS_DESC,
                "items": _FINDING_ITEM_SCHEMA,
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
                "description": _FINDINGS_DESC,
                "items": _FINDING_ITEM_SCHEMA,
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
    "read_output": {
        "type": "object",
        "properties": {
            "output_id": {
                "type": "string",
                "description": (
                    "ID da saida grande salva em disco (vem no resumo/ponteiro quando "
                    "a saida de um comando e offloadada). Obrigatorio para ler o bruto."
                ),
            },
            "grep": {
                "type": "string",
                "description": "Filtra linhas por regex antes de paginar (opcional).",
                "default": "",
            },
            "offset": {
                "type": "integer",
                "description": "Linha inicial (paginacao).",
                "default": 0,
            },
            "limit": {
                "type": "integer",
                "description": "Quantas linhas retornar a partir de offset.",
                "default": 200,
            },
        },
        "required": ["output_id"],
    },
    "recall": {
        "type": "object",
        "properties": {},
    },
    "screenshot": {
        "type": "object",
        "properties": {
            "name": {"type": "string", "description": "Nome do arquivo de evidencia."},
            "finding_id": {
                "type": "string",
                "description": "Finding ao qual vincular a evidencia (opcional).",
                "default": "",
            },
            "url": {
                "type": "string",
                "description": (
                    "PoC WEB. Vazio (padrao) = captura o estado ATUAL do navegador. "
                    "Informe so para reabrir um PoC GET simples (in-scope)."
                ),
                "default": "",
            },
            "command": {
                "type": "string",
                "description": (
                    "PoC NAO-WEB (RCE/RDP/SSH/SMB/banco/flag): comando que PROVA o acesso "
                    "(ex.: 'xfreerdp ... ; whoami ; hostname ; type flag'). Roda no "
                    "sandbox e a saida REAL vira print de terminal. Use isto em vez de "
                    "fotografar acesso nao-web num navegador vazio (sai branco). A prova "
                    "vem SEMPRE da execucao real: nao ha campo de texto fornecido pelo agente."
                ),
                "default": "",
            },
        },
        "required": ["name"],
    },
    "proxy_flows": {
        "type": "object",
        "properties": {
            "limit": {
                "type": "integer",
                "description": "Quantas requisicoes recentes listar.",
                "default": 30,
            },
        },
    },
    "ask_operator": {
        "type": "object",
        "properties": {
            "question": {
                "type": "string",
                "description": "Pergunta/decisao a levar ao operador pelo chat.",
            },
            "timeout_s": {
                "type": "integer",
                "description": "Tempo maximo de espera pela resposta (s).",
                "default": 1800,
            },
        },
        "required": ["question"],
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
                "description": (
                    "Papel do agente a criar: planner | researcher (gerentes que te "
                    "aconselham) | recon | exploit | post_exploit | reporter | retester."
                ),
            },
            "task": {"type": "string", "description": "Tarefa a atribuir ao agente."},
            "skills": {
                "type": "array",
                "description": (
                    "create_agent: 1-5 skills (nomes do catalogo) injetadas no prompt do "
                    "agente ao nascer, ex.: recon -> [nmap, httpx, katana]; XSS -> [xss, dalfox]."
                ),
                "items": {"type": "string"},
            },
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
                "description": _FINDINGS_DESC + " (agent_finish).",
                "items": _FINDING_ITEM_SCHEMA,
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
                    "add_asset | add_edge | add_tarefa | record_result | "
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
            "role": {"type": "string", "description": "Papel da tarefa (add_tarefa)."},
            "objective": {"type": "string", "description": "Objetivo da tarefa (add_tarefa)."},
            "tarefa_id": {"type": "string", "description": "Tarefa associado (record_result)."},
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
    #: Skills injetadas no prompt no spawn (para a contabilidade de cobertura).
    loaded_skills: list[str] = field(default_factory=list)
    #: Model tiering (P-004): modelo preferido deste agente (ex.: barato para o
    #: REPORTER). None = usa o pool padrao do gateway.
    model: str | None = None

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
    skills: tuple[str, ...] = (),
    tool_rag: bool = False,
    rag_query: str = "",
    tool_rag_topk: int = 12,
) -> Agent:
    """Constrói o agente da fase 1 para o papel dado.

    - (opcional) Tool-RAG: poda ``tool_names`` por relevancia a ``rag_query``;
    - renderiza o system prompt (Jinja) com papel + escopo + tools;
    - injeta no prompt o corpo das ``skills`` pedidas (expertise desde o spawn);
    - resolve ``tool_names`` em callables registrados (anubis.tools);
    - liga o gateway como backend de LLM.
    """
    from anubis.skills.loader import render_skills_block

    if tool_rag and rag_query:
        from anubis.agents.toolrag import project_tools

        descs = {name: get_tool(name).description for name in tool_names}
        tool_names = project_tools(tool_names, descs, rag_query, topk=tool_rag_topk)

    tools = {name: get_tool(name) for name in tool_names}
    instructions = _render_system_prompt(
        role, scope_text, list(tool_names), mcp_connections=mcp_connections
    )
    loaded: list[str] = []
    if skills:
        block, loaded, _unknown = render_skills_block(list(skills))
        if block:
            instructions = f"{instructions}\n\n{block}"
    # Model tiering (P-004): papeis baratos usam cheap_model quando configurado.
    cheap = gateway.settings.cheap_model
    agent_model = cheap if (cheap and role in CHEAP_ROLES) else None
    return Agent(
        name=role.value,
        role=role,
        instructions=instructions,
        tools=tools,
        gateway=gateway,
        tool_schemas=[
            {"name": name, "parameters": _schema_for(name, tools[name])} for name in tool_names
        ],
        loaded_skills=loaded,
        model=agent_model,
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


