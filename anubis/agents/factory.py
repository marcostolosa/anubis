"""Factory de agentes (camada ②) — Graph of Agents.

Monta cada agente com seu system prompt (anubis/agents/prompts) e o subconjunto
de tools do seu papel (anubis.agents.roles.ROLE_TOOLS), ligado ao LLMGateway.

Skeleton: a construção real usa o openai-agents SDK na fase 2.
"""

from __future__ import annotations

from anubis.agents.roles import ROLE_TOOLS, Role
from anubis.llm.gateway import LLMGateway


def build_agent(role: Role, gateway: LLMGateway):  # -> Agent (openai-agents)
    """Constrói um agente para o papel dado.

    TODO(fase 2):
      - renderizar o system prompt (Jinja) com escopo + papel
      - resolver ROLE_TOOLS[role] em callables registrados (anubis.tools)
      - instanciar o Agent do openai-agents com o gateway como backend
    """
    _tools = ROLE_TOOLS[role]
    raise NotImplementedError(f"build_agent({role}) — skeleton (fase 2).")
