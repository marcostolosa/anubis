"""Camada ③ — gateway de LLM (multi-provider via LiteLLM).

Um único ponto de integração: todo o resto do ANUBIS fala com `LLMGateway`,
nunca com um SDK de provedor direto. Isso torna a escolha de provedor/modelo
reversível (decisão que o gestor aprova) e habilita pool + rotação + failover.

Skeleton: a interface está desenhada; a chamada real ao LiteLLM e a contabilidade
de budget entram na fase 0/1 (ver INSTRUCTIONS.md).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from anubis.config.settings import LLMSettings


@dataclass
class LLMResponse:
    """Resposta normalizada, agnóstica de provedor."""

    content: str
    model: str
    input_tokens: int = 0
    output_tokens: int = 0
    raw: Any = None


@dataclass
class LLMGateway:
    """Fachada sobre o LiteLLM com pool/failover e budget.

    Ordem de tentativa: ``settings.model`` e depois cada ``settings.fallback_models``.
    """

    settings: LLMSettings
    _spent_tokens: int = field(default=0, init=False)

    @property
    def models(self) -> list[str]:
        return [self.settings.model, *self.settings.fallback_models]

    def complete(self, messages: list[dict[str, str]], **kwargs: Any) -> LLMResponse:
        """Completa um prompt tentando os modelos em ordem, com failover.

        TODO(fase 1):
          - importar litellm e chamar ``litellm.completion(model=..., messages=...)``
          - capturar rate-limit/erros de provedor e cair para o próximo modelo
          - somar tokens em ``_spent_tokens`` e respeitar ``settings.token_budget``
          - registrar uso (anubis.llm.recording) para custo por scan
        """
        raise NotImplementedError("LLMGateway.complete — skeleton (fase 1).")

    def budget_exceeded(self) -> bool:
        return self._spent_tokens >= self.settings.token_budget
