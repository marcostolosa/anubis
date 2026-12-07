"""Injecao de dependencias e autenticacao da API do portal.

Os componentes (store, service, tokens) vivem em ``app.state``; as dependencias
abaixo os expoem aos handlers. A sessao e um token Bearer assinado - sem cookie,
sem estado de sessao no servidor, sem CSRF.
"""

from __future__ import annotations

from fastapi import Depends, HTTPException, Request, status

from anubis.portal.config import PortalSettings
from anubis.portal.models import Role, User
from anubis.portal.security import SessionTokens
from anubis.portal.service import ScanService
from anubis.portal.store import PortalStore


def get_store(request: Request) -> PortalStore:
    store: PortalStore = request.app.state.store
    return store


def get_service(request: Request) -> ScanService:
    service: ScanService = request.app.state.service
    return service


def get_tokens(request: Request) -> SessionTokens:
    tokens: SessionTokens = request.app.state.tokens
    return tokens


def get_portal_settings(request: Request) -> PortalSettings:
    settings: PortalSettings = request.app.state.portal_settings
    return settings


def _bearer(request: Request) -> str | None:
    header = request.headers.get("Authorization", "")
    prefix = "Bearer "
    if header.startswith(prefix):
        token = header[len(prefix) :].strip()
        return token or None
    return None


def get_current_user(
    request: Request,
    store: PortalStore = Depends(get_store),
    tokens: SessionTokens = Depends(get_tokens),
) -> User:
    token = _bearer(request)
    if token is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "credenciais ausentes")
    user_id = tokens.read(token)
    if user_id is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "sessao invalida ou expirada")
    user = store.get_user(user_id)
    if user is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "usuario nao encontrado")
    return user


def require_admin(user: User = Depends(get_current_user)) -> User:
    if user.role is not Role.ADMIN:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "requer papel admin")
    return user
