"""Camada ③ - gateway de LLM (multi-provider via LiteLLM).

Um único ponto de integração: todo o resto do ANUBIS fala com `LLMGateway`,
nunca com um SDK de provedor direto. Isso torna a escolha de provedor/modelo
reversível (decisão que o gestor aprova) e habilita pool + rotação + failover.

A chamada real usa ``litellm.completion`` (sintaxe OpenAI, agnóstica de provedor).
O ``litellm`` é importado de forma preguiçosa dentro de ``complete`` para que o
módulo importe mesmo sem o pacote instalado (facilita testes e o esqueleto).
"""

from __future__ import annotations

import logging
import threading
from dataclasses import dataclass, field
from typing import Any

from anubis.config.settings import LLMSettings
from anubis.llm.subscription import SubscriptionCLIError, complete_with_subscription

logger = logging.getLogger(__name__)

#: Cota reservada por chamada em voo (estimativa conservadora). Limita o overshoot
#: de budget quando varios workers chamam o LLM em paralelo: assim que a soma
#: gasto+reservado cruza o teto, as proximas chamadas ja sao recusadas.
_RESERVE_TOKENS = 4096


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


def _is_anthropic(model: str) -> bool:
    """O modelo fala com a API Anthropic (que suporta prompt caching por breakpoint)."""
    m = model.lower()
    return m.startswith("anthropic/") or "claude" in m


_CACHE_CONTROL = {"type": "ephemeral"}


def apply_prompt_caching(
    model: str, messages: list[dict[str, Any]], kwargs: dict[str, Any]
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Marca o prefixo estável (system prompt + tools) com ``cache_control`` para a Anthropic.

    A Anthropic nao cacheia sozinha: exige breakpoints explicitos. O system prompt e
    as tools sao imutaveis durante toda a tarefa (ver ``_trim_context``, que preserva
    system+goal), entao marcamos o ultimo bloco do system e a ultima tool. Sem isto, o
    input inteiro (ate ~100k tokens) era re-cobrado a cada um dos ate 200-300 turnos.

    Nao muta ``messages``/``kwargs`` do chamador (os agentes reusam as mesmas listas):
    devolve copias rasas so dos itens alterados. Para modelos nao-Anthropic devolve a
    entrada inalterada (cache_control nao se aplica).
    """
    if not _is_anthropic(model):
        return messages, kwargs

    new_messages = messages
    for i, msg in enumerate(messages):
        if msg.get("role") != "system":
            continue
        content = msg.get("content")
        if isinstance(content, str) and content:
            block = {"type": "text", "text": content, "cache_control": dict(_CACHE_CONTROL)}
            new_messages = list(messages)
            new_messages[i] = {**msg, "content": [block]}
        break

    tools = kwargs.get("tools")
    if isinstance(tools, list) and tools and isinstance(tools[-1], dict):
        new_tools = list(tools)
        new_tools[-1] = {**tools[-1], "cache_control": dict(_CACHE_CONTROL)}
        kwargs = {**kwargs, "tools": new_tools}

    # Cache incremental do historico (3o breakpoint; a Anthropic permite ate 4): um
    # cache_control na ULTIMA mensagem user faz o provider reusar todo o prefixo da
    # conversa turno a turno - o historico (ate ~100k tokens) vira cache-read e so o
    # sufixo novo (assistant+tool desde o ultimo turno do user) e processado. Sem isto,
    # so system+tools eram cacheados e as mensagens reprocessadas inteiras a cada turno.
    # So em mensagem role=user com conteudo string nao-vazio: e o shape que o litellm
    # converte com seguranca para bloco de texto com cache_control; nao mexe em
    # assistant+tool_calls nem em tool_result. Nao muta a lista do chamador.
    for i in range(len(new_messages) - 1, -1, -1):
        msg = new_messages[i]
        if msg.get("role") != "user":
            continue
        content = msg.get("content")
        if isinstance(content, str) and content.strip():
            block = {"type": "text", "text": content, "cache_control": dict(_CACHE_CONTROL)}
            if new_messages is messages:
                new_messages = list(messages)
            new_messages[i] = {**msg, "content": [block]}
        break

    return new_messages, kwargs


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
    #: Tokens de input servidos do cache (prompt caching). > 0 = cache hit.
    cached_tokens: int = 0
    tool_calls: list[ToolCall] = field(default_factory=list)
    #: True quando a resposta do provedor veio num formato inesperado (C-008): o loop
    #: NAO pode confundir isso com "sem acao/idle" - e um erro que aciona failover.
    malformed: bool = False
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
    #: Breakdown do uso (telemetria, O-002): input, output e tokens servidos do cache.
    _spent_input: int = field(default=0, init=False)
    _spent_output: int = field(default=0, init=False)
    _spent_cached: int = field(default=0, init=False)
    #: Tokens reservados por chamadas EM VOO (ainda sem uso real conhecido). Soma ao
    #: gasto no check de budget para limitar o overshoot quando N workers chamam em
    #: paralelo (C-005: antes era check-then-act, e os N passavam juntos).
    _reserved: int = field(default=0, init=False)
    # Protege o contador de tokens: os agentes raciocinam EM PARALELO (sem serializar
    # a chamada ao LLM), so a contabilidade (check+reserva+commit) e serializada.
    _token_lock: threading.Lock = field(default_factory=threading.Lock, init=False, repr=False)
    #: Backpressure (P-007): limita chamadas de LLM simultaneas. None = sem limite.
    _sem: threading.BoundedSemaphore | None = field(default=None, init=False, repr=False)

    def __post_init__(self) -> None:
        limit = getattr(self.settings, "max_concurrency", 0) or 0
        self._sem = threading.BoundedSemaphore(limit) if limit > 0 else None

    @property
    def models(self) -> list[str]:
        return [self.settings.model, *self.settings.fallback_models]

    @property
    def spent_tokens(self) -> int:
        return self._spent_tokens

    @property
    def usage(self) -> dict[str, int]:
        """Breakdown acumulado (input, output, cached, total) para telemetria."""
        with self._token_lock:
            return {
                "input_tokens": self._spent_input,
                "output_tokens": self._spent_output,
                "cached_tokens": self._spent_cached,
                "total_tokens": self._spent_tokens,
            }

    def _account(self, input_tokens: int, output_tokens: int, cached_tokens: int) -> None:
        """Acumula o breakdown de uso (sob lock)."""
        with self._token_lock:
            self._spent_input += input_tokens
            self._spent_output += output_tokens
            self._spent_cached += cached_tokens

    def _reserve(self) -> None:
        """Reserva (sob lock) a cota de uma chamada; levanta se estouraria o budget."""
        with self._token_lock:
            budget = self.settings.token_budget
            if budget > 0 and (self._spent_tokens + self._reserved) >= budget:
                raise BudgetExceededError(
                    f"token budget atingido: {self._spent_tokens}+{self._reserved} >= {budget}"
                )
            self._reserved += _RESERVE_TOKENS

    def _commit(self, actual: int) -> None:
        """Libera a reserva e soma o uso real (0 quando a chamada falhou)."""
        with self._token_lock:
            self._reserved = max(0, self._reserved - _RESERVE_TOKENS)
            self._spent_tokens += actual

    def complete(
        self, messages: list[dict[str, Any]], *, model: str | None = None, **kwargs: Any
    ) -> LLMResponse:
        """Completa um prompt tentando os modelos em ordem, com failover.

        - ``model`` opcional (model tiering, P-004): usa esse modelo em vez do pool
          padrao (ex.: rotear o REPORTER para um modelo barato);
        - reserva a cota sob lock ANTES da chamada (budget correto em paralelo);
        - importa ``litellm`` e chama ``litellm.completion(model=..., messages=...)``;
        - captura rate-limit/erros de provedor e cai para o próximo modelo;
        - soma o uso real em ``_spent_tokens`` e respeita ``settings.token_budget``;
        - normaliza para :class:`LLMResponse` (conteúdo + tool-calls + uso).
        """
        self._reserve()
        if self._sem is not None:
            self._sem.acquire()  # backpressure: espera uma vaga de concorrencia (P-007)
        committed = False
        try:
            if self.settings.backend in {"codex", "claude"}:
                resp = self._complete_subscription(messages, **kwargs)
                self._commit(resp.total_tokens)
                self._account(resp.input_tokens, resp.output_tokens, resp.cached_tokens)
                committed = True
                return resp

            import litellm  # import preguiçoso: módulo importa sem o pacote

            if self.settings.api_base:
                kwargs.setdefault("api_base", self.settings.api_base)

            candidates = [model] if model else self.models
            non_recoverable = _non_recoverable_errors(litellm)
            last_error: Exception | None = None
            for candidate in candidates:
                # Marca o prefixo estavel (system + tools) com cache_control p/ Anthropic.
                call_messages, call_kwargs = apply_prompt_caching(candidate, messages, kwargs)
                try:
                    raw = litellm.completion(model=candidate, messages=call_messages, **call_kwargs)
                except non_recoverable:
                    # Erro claramente não-provedor (kwargs inválido, request malformado,
                    # auth): não adianta tentar outro modelo e esconder o bug - propaga.
                    raise
                except Exception as exc:  # noqa: BLE001 - transitório de provedor/rede → failover
                    last_error = exc
                    continue
                response = self._normalize(candidate, raw)
                if response.malformed:
                    # Nao e "sem acao": aciona failover para o proximo modelo (C-008).
                    last_error = LLMError(f"resposta malformada do modelo {candidate}")
                    continue
                self._commit(response.total_tokens)
                self._account(response.input_tokens, response.output_tokens, response.cached_tokens)
                committed = True
                return response

            raise LLMError(
                f"todos os modelos falharam ({', '.join(candidates)}): {last_error}"
            ) from last_error
        finally:
            if self._sem is not None:
                self._sem.release()
            if not committed:
                self._commit(0)  # libera a reserva quando a chamada falhou

    def _complete_subscription(
        self, messages: list[dict[str, Any]], **kwargs: Any
    ) -> LLMResponse:
        """Usa o login local do Codex/Claude Code sem acessar suas credenciais."""
        tools = kwargs.pop("tools", None)
        # O CLI de assinatura (claude --print / codex exec) decide a resposta; opcoes
        # de sampling e da API (max_tokens, temperature, top_p, tool_choice, etc.) nao
        # se aplicam ao backend de assinatura e sao ignoradas, nao sao erro.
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
        return LLMResponse(
            content=raw.content,
            model=f"{backend}-subscription/{self.settings.subscription_model or 'default'}",
            input_tokens=raw.input_tokens,
            output_tokens=raw.output_tokens,
            tool_calls=[ToolCall(**call) for call in raw.tool_calls],
            raw=raw.raw,
        )

    @staticmethod
    def _normalize(model: str, raw: Any) -> LLMResponse:
        """Converte a resposta do LiteLLM (estilo OpenAI) em :class:`LLMResponse`."""
        content = ""
        malformed = False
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
            # C-008: formato inesperado - marca como malformado (vira failover no
            # complete), em vez de virar silenciosamente "sem acao".
            content = ""
            malformed = True
            logger.warning("resposta do LLM malformada (modelo %s); acionando failover", model)

        input_tokens = 0
        output_tokens = 0
        cached_tokens = 0
        usage = getattr(raw, "usage", None)
        if usage is not None:
            input_tokens = int(getattr(usage, "prompt_tokens", 0) or 0)
            output_tokens = int(getattr(usage, "completion_tokens", 0) or 0)
            # Tokens servidos do cache: a Anthropic expoe cache_read_input_tokens;
            # o formato OpenAI expoe prompt_tokens_details.cached_tokens.
            cached_tokens = int(getattr(usage, "cache_read_input_tokens", 0) or 0)
            if not cached_tokens:
                details = getattr(usage, "prompt_tokens_details", None)
                if details is not None:
                    cached_tokens = int(getattr(details, "cached_tokens", 0) or 0)

        return LLMResponse(
            content=content,
            model=model,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            cached_tokens=cached_tokens,
            tool_calls=tool_calls,
            malformed=malformed,
            raw=raw,
        )

    def budget_exceeded(self) -> bool:
        # token_budget <= 0 significa SEM limite (o usuario nao definiu um teto).
        return self.settings.token_budget > 0 and self._spent_tokens >= self.settings.token_budget
