"""Camada ③ - gateway de LLM (multi-provider via LiteLLM).

Um único ponto de integração: todo o resto do ANUBIS fala com `LLMGateway`,
nunca com um SDK de provedor direto. Isso torna a escolha de provedor/modelo
reversível (decisão que o gestor aprova) e habilita pool + rotação + failover.

A chamada real usa ``litellm.completion`` (sintaxe OpenAI, agnóstica de provedor).
O ``litellm`` é importado de forma preguiçosa dentro de ``complete`` para que o
módulo importe mesmo sem o pacote instalado (facilita testes e o esqueleto).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from anubis.config.settings import LLMSettings
from anubis.llm.subscription import SubscriptionCLIError, complete_with_subscription


class BudgetExceededError(RuntimeError):
    """Lançada quando o teto de tokens do scan foi atingido (ver anubis.guard)."""


class LLMError(RuntimeError):
    """Todos os modelos do pool falharam para esta requisição."""


#: Erros do cliente que NÃO devem acionar failover (mesmo resultado em todo modelo)
#: e que mascarariam um bug se virassem LLMError.
_NON_RECOVERABLE_BUILTINS: tuple[type[BaseException], ...] = (
    TypeError,
    ValueError,
    KeyError,
    AttributeError,
    NameError,
    ImportError,
)
_NON_RECOVERABLE_LITELLM = (
    "BadRequestError",
    "AuthenticationError",
    "PermissionDeniedError",
    "NotFoundError",
    "UnprocessableEntityError",
)


def _non_recoverable_errors(litellm_mod: Any) -> tuple[type[BaseException], ...]:
    """Tupla de exceções que devem ser re-levantadas em vez de acionar failover."""
    dynamic = tuple(
        exc
        for name in _NON_RECOVERABLE_LITELLM
        if isinstance(exc := getattr(litellm_mod, name, None), type)
        and issubclass(exc, BaseException)
    )
    return _NON_RECOVERABLE_BUILTINS + dynamic


@dataclass
class ToolCall:
    """Pedido de chamada de ferramenta normalizado (estilo OpenAI tool-calls)."""

    id: str
    name: str
    arguments: str  # JSON bruto como string, decodificado por quem executa


@dataclass
class LLMResponse:
    """Resposta normalizada, agnóstica de provedor."""

    content: str
    model: str
    input_tokens: int = 0
    output_tokens: int = 0
    tool_calls: list[ToolCall] = field(default_factory=list)
    raw: Any = None

    @property
    def total_tokens(self) -> int:
        return self.input_tokens + self.output_tokens


@dataclass
class LLMGateway:
    """Fachada sobre o LiteLLM com pool/failover e budget.

    Ordem de tentativa: ``settings.model`` e depois cada ``settings.fallback_models``.
    Um erro de provedor (rate-limit, indisponibilidade, etc.) em um modelo faz o
    gateway cair para o próximo. Se todos falharem, levanta :class:`LLMError`.
    """

    settings: LLMSettings
    _spent_tokens: int = field(default=0, init=False)

    @property
    def models(self) -> list[str]:
        return [self.settings.model, *self.settings.fallback_models]

    @property
    def spent_tokens(self) -> int:
        return self._spent_tokens

    def complete(self, messages: list[dict[str, Any]], **kwargs: Any) -> LLMResponse:
        """Completa um prompt tentando os modelos em ordem, com failover.

        - importa ``litellm`` e chama ``litellm.completion(model=..., messages=...)``;
        - captura rate-limit/erros de provedor e cai para o próximo modelo;
        - soma tokens em ``_spent_tokens`` e respeita ``settings.token_budget``;
        - normaliza para :class:`LLMResponse` (conteúdo + tool-calls + uso).
        """
        if self.budget_exceeded():
            raise BudgetExceededError(
                f"token budget atingido: {self._spent_tokens} >= {self.settings.token_budget}"
            )

        if self.settings.backend in {"codex", "claude"}:
            return self._complete_subscription(messages, **kwargs)

        import litellm  # import preguiçoso: módulo importa sem o pacote

        if self.settings.api_base:
            kwargs.setdefault("api_base", self.settings.api_base)

        non_recoverable = _non_recoverable_errors(litellm)
        last_error: Exception | None = None
        for model in self.models:
            try:
                raw = litellm.completion(model=model, messages=messages, **kwargs)
            except non_recoverable:
                # Erro claramente não-provedor (kwargs inválido, request malformado,
                # auth): não adianta tentar outro modelo e esconder o bug - propaga.
                raise
            except Exception as exc:  # noqa: BLE001 - erro transitório de provedor/rede → failover
                last_error = exc
                continue
            response = self._normalize(model, raw)
            self._spent_tokens += response.total_tokens
            return response

        raise LLMError(
            f"todos os modelos falharam ({', '.join(self.models)}): {last_error}"
        ) from last_error

    def _complete_subscription(
        self, messages: list[dict[str, Any]], **kwargs: Any
    ) -> LLMResponse:
        """Usa o login local do Codex/Claude Code sem acessar suas credenciais."""
        tools = kwargs.pop("tools", None)
        kwargs.pop("tool_choice", None)
        if kwargs:
            unsupported = ", ".join(sorted(kwargs))
            raise TypeError(f"opções não suportadas pelo backend de assinatura: {unsupported}")
        backend = self.settings.backend
        if backend not in {"codex", "claude"}:
            raise ValueError(f"backend de assinatura inválido: {backend}")
        try:
            raw = complete_with_subscription(
                backend,
                messages,
                tools=tools,
                model=self.settings.subscription_model,
            )
        except SubscriptionCLIError as exc:
            raise LLMError(str(exc)) from exc
        response = LLMResponse(
            content=raw.content,
            model=f"{backend}-subscription/{self.settings.subscription_model or 'default'}",
            input_tokens=raw.input_tokens,
            output_tokens=raw.output_tokens,
            tool_calls=[ToolCall(**call) for call in raw.tool_calls],
            raw=raw.raw,
        )
        self._spent_tokens += response.total_tokens
        return response

    @staticmethod
    def _normalize(model: str, raw: Any) -> LLMResponse:
        """Converte a resposta do LiteLLM (estilo OpenAI) em :class:`LLMResponse`."""
        content = ""
        tool_calls: list[ToolCall] = []
        try:
            message = raw.choices[0].message
            content = getattr(message, "content", None) or ""
            raw_tool_calls = getattr(message, "tool_calls", None) or []
            for call in raw_tool_calls:
                fn = getattr(call, "function", None)
                tool_calls.append(
                    ToolCall(
                        id=getattr(call, "id", "") or "",
                        name=getattr(fn, "name", "") or "",
                        arguments=getattr(fn, "arguments", "") or "{}",
                    )
                )
        except (AttributeError, IndexError, TypeError):
            content = ""

        input_tokens = 0
        output_tokens = 0
        usage = getattr(raw, "usage", None)
        if usage is not None:
            input_tokens = int(getattr(usage, "prompt_tokens", 0) or 0)
            output_tokens = int(getattr(usage, "completion_tokens", 0) or 0)

        return LLMResponse(
            content=content,
            model=model,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            tool_calls=tool_calls,
            raw=raw,
        )

    def budget_exceeded(self) -> bool:
        return self._spent_tokens >= self.settings.token_budget
