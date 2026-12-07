"""Fabrica do app FastAPI do Portal do Consultor.

Serve a API (``/api/*``) e o build estatico do frontend React (SPA fallback).
Os componentes (store, service, tokens) ficam em ``app.state`` e podem ser
injetados - os testes passam um ``ScanService`` com executor sincrono e um motor
de scan mockado.
"""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI, HTTPException, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse

from anubis.portal.api import router
from anubis.portal.config import PortalSettings, load_portal_settings
from anubis.portal.security import SessionTokens
from anubis.portal.service import ScanService
from anubis.portal.store import PortalStore


def create_app(
    *,
    settings: PortalSettings | None = None,
    store: PortalStore | None = None,
    service: ScanService | None = None,
) -> FastAPI:
    """Monta e devolve o app FastAPI do portal."""
    portal_settings = settings or load_portal_settings()
    if store is None:
        store = PortalStore(portal_settings.data_dir / "portal.json")
        # Boot: um reinicio/queda mata o executor, entao scans ainda 'rodando' no
        # estado sao orfaos. Marca-os como interrompidos para liberar o 'Continuar
        # engajamento'. So no store real (nao nos injetados pelos testes).
        store.reconcile_orphans()
    service = service or ScanService(store, portal_settings)
    tokens = SessionTokens(portal_settings.secret_key, portal_settings.session_max_age)

    app = FastAPI(
        title="4NUB15 - Portal do Consultor",
        version="0.1.0",
        description="Interface web do orquestrador de offensive security 4NUB15/ANUBIS.",
    )
    app.state.portal_settings = portal_settings
    app.state.store = store
    app.state.service = service
    app.state.tokens = tokens

    if portal_settings.cors_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=portal_settings.cors_origins,
            allow_credentials=True,
            allow_methods=["*"],
            allow_headers=["*"],
        )

    @app.get("/api/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "service": "anubis-portal"}

    app.include_router(router)
    _mount_frontend(app, portal_settings.frontend_dist)
    return app


def _mount_frontend(app: FastAPI, dist: Path) -> None:
    """Serve o SPA do Vite com fallback de index.html para rotas do cliente."""
    index = dist / "index.html"

    @app.get("/{full_path:path}", include_in_schema=False)
    def spa(full_path: str) -> FileResponse:
        if full_path.startswith("api"):
            raise HTTPException(status.HTTP_404_NOT_FOUND, "rota de API nao encontrada")
        if not index.exists():
            raise HTTPException(
                status.HTTP_404_NOT_FOUND,
                "frontend nao compilado: rode `npm run build` em anubis/portal/frontend.",
            )
        candidate = (dist / full_path).resolve()
        # Serve o arquivo pedido quando existir e estiver dentro do dist (anti path-traversal).
        if full_path and _within(candidate, dist) and candidate.is_file():
            return FileResponse(candidate)
        return FileResponse(index)

    return None


def _within(candidate: Path, root: Path) -> bool:
    try:
        candidate.relative_to(root.resolve())
    except ValueError:
        return False
    return True
