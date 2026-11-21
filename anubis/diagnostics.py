"""Preflight operacional sem efeitos colaterais e sem exposição de segredos."""

from __future__ import annotations

import importlib
import logging
import os
import shutil
import sys
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any

from anubis.config.settings import Settings
from anubis.llm.subscription import auth_status

logger = logging.getLogger(__name__)


class CheckStatus(StrEnum):
    OK = "ok"
    WARN = "warn"
    FAIL = "fail"


@dataclass(frozen=True)
class DoctorCheck:
    name: str
    status: CheckStatus
    detail: str
    required: bool = True


def run_doctor(settings: Settings) -> list[DoctorCheck]:
    """Inspeciona dependências do backend escolhido sem criar rede/container."""
    checks = [
        DoctorCheck(
            "python",
            CheckStatus.OK if sys.version_info >= (3, 12) else CheckStatus.FAIL,
            f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
        ),
        _runs_dir_check(settings.runs_dir),
        _llm_check(settings),
        *_docker_checks(settings),
        _proxy_check(settings),
    ]
    return checks


def doctor_ready(checks: list[DoctorCheck]) -> bool:
    return all(check.status is not CheckStatus.FAIL for check in checks if check.required)


def _runs_dir_check(runs_dir: Path) -> DoctorCheck:
    candidate = runs_dir if runs_dir.exists() else runs_dir.parent
    writable = candidate.exists() and os.access(candidate, os.W_OK)
    return DoctorCheck(
        "runs_dir",
        CheckStatus.OK if writable else CheckStatus.FAIL,
        f"{runs_dir} ({'gravável' if writable else 'sem diretório pai gravável'})",
    )


def _llm_check(settings: Settings) -> DoctorCheck:
    backend = settings.llm.backend
    if backend in {"codex", "claude"}:
        state = auth_status(backend)
        installed = bool(state.get("installed"))
        logged_in = bool(state.get("logged_in"))
        if installed and logged_in:
            plan = state.get("plan") or "conta autenticada"
            return DoctorCheck("llm", CheckStatus.OK, f"{backend}: {plan}")
        detail = "CLI ausente" if not installed else "login ausente ou status indisponível"
        return DoctorCheck("llm", CheckStatus.FAIL, f"{backend}: {detail}")

    provider = settings.llm.model.partition("/")[0].lower()
    expected_keys = {
        "anthropic": ("ANTHROPIC_API_KEY",),
        "openai": ("OPENAI_API_KEY",),
        "openrouter": ("OPENROUTER_API_KEY",),
        "gemini": ("GEMINI_API_KEY", "GOOGLE_API_KEY"),
    }
    keys = expected_keys.get(provider)
    if settings.llm.api_base:
        return DoctorCheck("llm", CheckStatus.OK, "API custom/local configurada")
    if keys and not any(os.environ.get(name) for name in keys):
        return DoctorCheck("llm", CheckStatus.FAIL, f"credencial ausente para {provider}")
    detail = f"API {provider}" if keys else f"provider {provider}; valide credenciais no runtime"
    status = CheckStatus.OK if keys else CheckStatus.WARN
    return DoctorCheck("llm", status, detail)


def _docker_checks(settings: Settings) -> list[DoctorCheck]:
    try:
        docker_mod = importlib.import_module("docker")
        client: Any = docker_mod.from_env()
        client.ping()
    except Exception as exc:  # noqa: BLE001 - import/SDK/daemon variam por ambiente
        return [DoctorCheck("docker", CheckStatus.FAIL, _safe_error(exc))]

    checks = [DoctorCheck("docker", CheckStatus.OK, "daemon acessível")]
    try:
        client.images.get(settings.sandbox.image)
        checks.append(DoctorCheck("sandbox_image", CheckStatus.OK, settings.sandbox.image))
    except Exception as exc:  # noqa: BLE001 - SDK varia por versão
        checks.append(
            DoctorCheck(
                "sandbox_image",
                CheckStatus.FAIL,
                f"{settings.sandbox.image}: {_safe_error(exc)}",
            )
        )
    try:
        client.networks.get(settings.sandbox.network)
        checks.append(DoctorCheck("sandbox_network", CheckStatus.OK, settings.sandbox.network))
    except Exception:  # noqa: BLE001 - NotFound muda entre versões do SDK
        if settings.sandbox.auto_create_network:
            checks.append(
                DoctorCheck(
                    "sandbox_network",
                    CheckStatus.WARN,
                    f"{settings.sandbox.network}: será criada no primeiro scan",
                )
            )
        else:
            checks.append(
                DoctorCheck(
                    "sandbox_network",
                    CheckStatus.FAIL,
                    f"{settings.sandbox.network}: ausente e auto-create desligado",
                )
            )
    try:
        client.close()
    except Exception as exc:  # noqa: BLE001 - cleanup diagnóstico
        logger.debug("falha ao fechar cliente Docker do preflight: %s", type(exc).__name__)
    return checks


def _proxy_check(settings: Settings) -> DoctorCheck:
    executable = shutil.which("mitmdump")
    if executable:
        return DoctorCheck(
            "mitmproxy", CheckStatus.OK, executable, required=settings.enable_proxy
        )
    status = CheckStatus.FAIL if settings.enable_proxy else CheckStatus.WARN
    return DoctorCheck(
        "mitmproxy",
        status,
        "ausente; obrigatório quando ANUBIS_ENABLE_PROXY=true",
        required=settings.enable_proxy,
    )


def _safe_error(exc: BaseException) -> str:
    """Mensagem curta; nunca inclui environment, headers ou objetos do SDK."""
    return f"{type(exc).__name__}: {str(exc)[:240]}"
