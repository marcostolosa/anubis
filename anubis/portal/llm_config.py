"""Ponte entre a ``LLMConfig`` do portal e a ``LLMSettings`` do motor.

Traduz o provedor escolhido no portal para a sintaxe LiteLLM (``provider/model``)
e para a env de API key correta, aplica a config sobre as ``Settings`` do motor e
testa a conexao com uma chamada minima. O portal nunca fala com um SDK de provedor
direto: tudo passa pelo gateway LiteLLM existente (``anubis.llm.gateway``).
"""

from __future__ import annotations

import os
from typing import Literal

from anubis.config.settings import Settings
from anubis.portal.models import LLMConfig, LLMProvider

#: Env que o LiteLLM le para a API key de cada provedor de API.
_PROVIDER_ENV: dict[LLMProvider, str] = {
    LLMProvider.OPENROUTER: "OPENROUTER_API_KEY",
    LLMProvider.ANTHROPIC: "ANTHROPIC_API_KEY",
    LLMProvider.OPENAI: "OPENAI_API_KEY",
    LLMProvider.GOOGLE: "GEMINI_API_KEY",
}

#: Prefixo LiteLLM por provedor de API (aplicado quando o model nao traz um).
_PROVIDER_PREFIX: dict[LLMProvider, str] = {
    LLMProvider.OPENROUTER: "openrouter",
    LLMProvider.ANTHROPIC: "anthropic",
    LLMProvider.OPENAI: "openai",
    LLMProvider.GOOGLE: "gemini",
}

_SUBSCRIPTION = {LLMProvider.CODEX, LLMProvider.CLAUDE}
_API_PROVIDERS = {
    LLMProvider.OPENROUTER,
    LLMProvider.ANTHROPIC,
    LLMProvider.OPENAI,
    LLMProvider.GOOGLE,
}


def provider_env_var(provider: LLMProvider) -> str | None:
    """Nome da env de API key do provedor, ou ``None`` (local/assinatura)."""
    return _PROVIDER_ENV.get(provider)


def backend_for(provider: LLMProvider) -> Literal["api", "codex", "claude"]:
    """Mapeia o provedor do portal para o ``backend`` do motor."""
    if provider is LLMProvider.CODEX:
        return "codex"
    if provider is LLMProvider.CLAUDE:
        return "claude"
    return "api"


def litellm_model(cfg: LLMConfig) -> str:
    """Monta o slug LiteLLM (``provider/model``) a partir da config.

    Respeita um slug que o usuario ja tenha prefixado (contem ``/``) e, no
    OpenRouter, garante o prefixo ``openrouter/``. Para ``local`` devolve o model
    como esta (o usuario fornece o slug completo + ``api_base``).
    """
    model = cfg.model.strip()
    provider = cfg.provider
    if provider is LLMProvider.OPENROUTER:
        return model if model.startswith("openrouter/") else f"openrouter/{model}"
    if provider in _API_PROVIDERS:
        prefix = _PROVIDER_PREFIX[provider]
        return model if "/" in model else f"{prefix}/{model}"
    return model


def validate_config(cfg: LLMConfig, *, has_key: bool) -> str | None:
    """Valida a config antes de salvar. Devolve o motivo da recusa, ou ``None``.

    ``has_key`` indica se existe uma API key (nova no corpo ou ja guardada).
    """
    provider = cfg.provider
    if provider in _SUBSCRIPTION:
        return None  # assinatura local: model opcional, sem key
    if not cfg.model.strip():
        return "informe o modelo (ex: deepseek/deepseek-chat)"
    if provider is LLMProvider.LOCAL:
        if not (cfg.api_base or "").strip():
            return "endpoint local exige api_base (ex: http://localhost:11434)"
        return None
    if not has_key:
        return f"o provedor {provider.value} exige uma API key"
    return None


def apply_to_settings(base: Settings, cfg: LLMConfig) -> Settings:
    """Devolve uma copia de ``base`` com a camada LLM vinda da config do portal."""
    backend = backend_for(cfg.provider)
    if backend in ("codex", "claude"):
        # Assinatura Claude: padrao Opus 4.8 (alias "opus" = ultimo Opus, o melhor
        # para cyber segundo a Anthropic) quando o operador nao escolhe um modelo.
        default_model = "opus" if cfg.provider is LLMProvider.CLAUDE else None
        llm = base.llm.model_copy(
            update={
                "backend": backend,
                "subscription_model": cfg.model.strip() or default_model,
            }
        )
    else:
        llm = base.llm.model_copy(
            update={
                "backend": "api",
                "model": litellm_model(cfg),
                "fallback_models": list(cfg.fallback_models),
                "api_base": (cfg.api_base or None),
            }
        )
    return base.model_copy(update={"llm": llm, "language": cfg.language or "pt-BR"})


def inject_env(cfg: LLMConfig) -> None:
    """Seta a env da API key do provedor para o LiteLLM enxergar no scan.

    Local e assinatura nao usam key. A key vive so no processo (os.environ), nunca
    e logada nem devolvida pela API.
    """
    env = provider_env_var(cfg.provider)
    if env and cfg.api_key:
        os.environ[env] = cfg.api_key
    # Assinatura Claude: injeta o token OAuth (de `claude setup-token`) e remove a
    # ANTHROPIC_API_KEY, que teria precedencia sobre o token no modo -p do claude.
    if cfg.provider is LLMProvider.CLAUDE and cfg.subscription_token:
        os.environ["CLAUDE_CODE_OAUTH_TOKEN"] = cfg.subscription_token
        os.environ.pop("ANTHROPIC_API_KEY", None)


def test_connection(cfg: LLMConfig) -> tuple[bool, str]:
    """Faz uma chamada minima pelo gateway para validar provedor/modelo/key.

    Devolve ``(ok, mensagem)``. Nao propaga excecao: qualquer falha vira ``False``
    com a mensagem do provedor (auth, modelo inexistente, rede).
    """
    from anubis.llm.gateway import LLMGateway

    inject_env(cfg)
    settings = apply_to_settings(Settings(), cfg)
    gateway = LLMGateway(settings.llm)
    try:
        resp = gateway.complete(
            [{"role": "user", "content": "ping"}],
            max_tokens=8,
        )
    except Exception as exc:  # noqa: BLE001 - qualquer falha do provedor vira mensagem
        return False, f"{type(exc).__name__}: {exc}"
    return True, f"ok - respondeu via {resp.model}"
