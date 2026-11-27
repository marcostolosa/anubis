"""Rotas da API do portal (prefixo ``/api``)."""

from __future__ import annotations

from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException, Response, status

from anubis.portal.deps import (
    get_current_user,
    get_service,
    get_store,
    get_tokens,
    require_admin,
)
from anubis.portal.graphview import GraphView
from anubis.portal.llm_config import test_connection, validate_config
from anubis.portal.models import (
    Engagement,
    LLMConfig,
    LLMProvider,
    Role,
    ScanRun,
    ScanStatus,
    User,
)
from anubis.portal.schemas import (
    EngagementIn,
    FindingOut,
    LLMConfigIn,
    LLMConfigOut,
    LLMTestResult,
    LoginRequest,
    MessageIn,
    RegisterRequest,
    ScanIn,
    TokenResponse,
    TranscriptOut,
    UserOut,
)
from anubis.portal.scope_io import authorize_target, validate_roe
from anubis.portal.security import SessionTokens, hash_password, verify_password
from anubis.portal.service import ScanService
from anubis.portal.store import PortalStore
from anubis.report.engine import EXPORT_FORMATS, export

router = APIRouter(prefix="/api")

_CONTENT_TYPE: dict[str, str] = {
    "sarif": "application/sarif+json",
    "md": "text/markdown; charset=utf-8",
    "json": "application/json",
    "csv": "text/csv; charset=utf-8",
    "pdf": "application/pdf",
    "html": "text/html; charset=utf-8",
    "sysreptor": "application/json",
}
_EXT: dict[str, str] = {
    "sarif": "sarif",
    "md": "md",
    "json": "json",
    "csv": "csv",
    "pdf": "pdf",
    "html": "html",
    "sysreptor": "json",
}


def _user_out(user: User) -> UserOut:
    return UserOut(id=user.id, username=user.username, role=user.role, created_at=user.created_at)


# -- auth ------------------------------------------------------------------
@router.post("/auth/register", response_model=UserOut, status_code=status.HTTP_201_CREATED)
def register(
    body: RegisterRequest,
    store: PortalStore = Depends(get_store),
) -> UserOut:
    """Cria um usuario. O primeiro usuario (bootstrap) vira admin.

    Depois do primeiro, so um admin autenticado pode registrar - imposto pelo
    handler de admin abaixo; este endpoint publico so serve o bootstrap.
    """
    if store.count_users() != 0:
        raise HTTPException(
            status.HTTP_403_FORBIDDEN,
            "registro aberto apenas para o primeiro usuario; peca a um admin.",
        )
    if store.user_by_username(body.username) is not None:
        raise HTTPException(status.HTTP_409_CONFLICT, "usuario ja existe")
    user = User(
        username=body.username.strip(),
        password_hash=hash_password(body.password),
        role=Role.ADMIN,
    )
    store.add_user(user)
    return _user_out(user)


@router.post("/auth/users", response_model=UserOut, status_code=status.HTTP_201_CREATED)
def create_user(
    body: RegisterRequest,
    store: PortalStore = Depends(get_store),
    admin: User = Depends(get_current_user),
) -> UserOut:
    """Admin cria consultores/admins adicionais."""
    if admin.role is not Role.ADMIN:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "requer papel admin")
    if store.user_by_username(body.username) is not None:
        raise HTTPException(status.HTTP_409_CONFLICT, "usuario ja existe")
    user = User(
        username=body.username.strip(),
        password_hash=hash_password(body.password),
        role=body.role,
    )
    store.add_user(user)
    return _user_out(user)


@router.post("/auth/login", response_model=TokenResponse)
def login(
    body: LoginRequest,
    store: PortalStore = Depends(get_store),
    tokens: SessionTokens = Depends(get_tokens),
) -> TokenResponse:
    user = store.user_by_username(body.username)
    if user is None or not verify_password(user.password_hash, body.password):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "usuario ou senha invalidos")
    return TokenResponse(token=tokens.issue(user.id), user=_user_out(user))


@router.get("/auth/me", response_model=UserOut)
def me(user: User = Depends(get_current_user)) -> UserOut:
    return _user_out(user)


# -- config de LLM ---------------------------------------------------------
def _llm_out(cfg: LLMConfig | None) -> LLMConfigOut:
    if cfg is None:
        return LLMConfigOut(
            provider=LLMProvider.OPENROUTER,
            model="",
            fallback_models=[],
            api_base=None,
            language="pt-BR",
            configured=False,
            api_key_set=False,
            updated_at=None,
        )
    return LLMConfigOut(
        provider=cfg.provider,
        model=cfg.model,
        fallback_models=cfg.fallback_models,
        api_base=cfg.api_base,
        language=cfg.language,
        configured=cfg.configured,
        api_key_set=bool(cfg.api_key),
        updated_at=cfg.updated_at,
    )


def _merge_llm_config(body: LLMConfigIn, existing: LLMConfig | None) -> LLMConfig:
    """Monta a config a partir do corpo, preservando a key guardada se o corpo nao traz uma."""
    new_key = body.api_key.strip() if body.api_key else None
    effective_key = new_key or (existing.api_key if existing else None)
    return LLMConfig(
        provider=body.provider,
        model=body.model.strip(),
        fallback_models=[m.strip() for m in body.fallback_models if m.strip()],
        api_base=(body.api_base or "").strip() or None,
        api_key=effective_key,
        language=(body.language or "pt-BR").strip() or "pt-BR",
    )


@router.get("/settings/llm", response_model=LLMConfigOut)
def get_llm_settings(
    store: PortalStore = Depends(get_store),
    _user: User = Depends(get_current_user),
) -> LLMConfigOut:
    """Status da config de LLM (sem expor a API key)."""
    return _llm_out(store.get_llm_config())


@router.put("/settings/llm", response_model=LLMConfigOut)
def put_llm_settings(
    body: LLMConfigIn,
    store: PortalStore = Depends(get_store),
    _admin: User = Depends(require_admin),
) -> LLMConfigOut:
    """Admin grava a config de LLM. Valida provedor/modelo/key antes de salvar."""
    candidate = _merge_llm_config(body, store.get_llm_config())
    reason = validate_config(candidate, has_key=bool(candidate.api_key))
    if reason is not None:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, reason)
    candidate.configured = True
    candidate.updated_at = datetime.now(UTC)
    return _llm_out(store.set_llm_config(candidate))


@router.post("/settings/llm/test", response_model=LLMTestResult)
def test_llm_settings(
    body: LLMConfigIn,
    store: PortalStore = Depends(get_store),
    _admin: User = Depends(require_admin),
) -> LLMTestResult:
    """Faz uma chamada minima ao provedor para validar a config (nao salva)."""
    candidate = _merge_llm_config(body, store.get_llm_config())
    reason = validate_config(candidate, has_key=bool(candidate.api_key))
    if reason is not None:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, reason)
    ok, message = test_connection(candidate)
    return LLMTestResult(ok=ok, message=message)


# -- engajamentos ----------------------------------------------------------
@router.get("/engagements", response_model=list[Engagement])
def list_engagements(
    store: PortalStore = Depends(get_store),
    _user: User = Depends(get_current_user),
) -> list[Engagement]:
    return store.list_engagements()


@router.post("/engagements", response_model=Engagement, status_code=status.HTTP_201_CREATED)
def create_engagement(
    body: EngagementIn,
    store: PortalStore = Depends(get_store),
    user: User = Depends(get_current_user),
) -> Engagement:
    roe = body.roe.to_roe()
    reason = validate_roe(roe)
    if reason is not None:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, reason)
    engagement = Engagement(name=body.name.strip(), roe=roe, created_by=user.id)
    return store.add_engagement(engagement)


@router.get("/engagements/{engagement_id}", response_model=Engagement)
def get_engagement(
    engagement_id: str,
    store: PortalStore = Depends(get_store),
    _user: User = Depends(get_current_user),
) -> Engagement:
    engagement = store.get_engagement(engagement_id)
    if engagement is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "engajamento nao encontrado")
    return engagement


@router.delete("/engagements/{engagement_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_engagement(
    engagement_id: str,
    store: PortalStore = Depends(get_store),
    service: ScanService = Depends(get_service),
    _user: User = Depends(get_current_user),
) -> Response:
    """Remove o engajamento, seus scans e os arquivos em disco."""
    if store.get_engagement(engagement_id) is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "engajamento nao encontrado")
    for scan_id in store.delete_engagement(engagement_id):
        service.purge_scan_dir(scan_id)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


# -- scans -----------------------------------------------------------------
@router.get("/engagements/{engagement_id}/scans", response_model=list[ScanRun])
def list_scans(
    engagement_id: str,
    store: PortalStore = Depends(get_store),
    _user: User = Depends(get_current_user),
) -> list[ScanRun]:
    if store.get_engagement(engagement_id) is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "engajamento nao encontrado")
    return store.list_scans(engagement_id)


@router.post(
    "/engagements/{engagement_id}/scans",
    response_model=ScanRun,
    status_code=status.HTTP_202_ACCEPTED,
)
def launch_scan(
    engagement_id: str,
    body: ScanIn,
    store: PortalStore = Depends(get_store),
    service: ScanService = Depends(get_service),
    user: User = Depends(get_current_user),
) -> ScanRun:
    engagement = store.get_engagement(engagement_id)
    if engagement is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "engajamento nao encontrado")
    # Pre-checagem de RoE: o portal nunca dispara um scan fora do escopo/janela.
    # O motor revalida de novo com require_authorization ao receber o scope_file.
    reason = authorize_target(engagement.roe, body.target.strip())
    if reason is not None:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, f"autorizacao negada: {reason}")
    scan = ScanRun(
        engagement_id=engagement.id,
        target=body.target.strip(),
        scan_mode=body.scan_mode,
        created_by=user.id,
        status=ScanStatus.QUEUED,
    )
    store.add_scan(scan)
    service.launch(engagement, scan)
    return scan


@router.get("/scans/{scan_id}", response_model=ScanRun)
def get_scan(
    scan_id: str,
    store: PortalStore = Depends(get_store),
    _user: User = Depends(get_current_user),
) -> ScanRun:
    scan = store.get_scan(scan_id)
    if scan is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "scan nao encontrado")
    return scan


@router.get("/scans/{scan_id}/graph", response_model=GraphView)
def scan_graph(
    scan_id: str,
    store: PortalStore = Depends(get_store),
    service: ScanService = Depends(get_service),
    _user: User = Depends(get_current_user),
) -> GraphView:
    scan = store.get_scan(scan_id)
    if scan is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "scan nao encontrado")
    return service.live_view(scan)


@router.get("/scans/{scan_id}/transcript", response_model=TranscriptOut)
def scan_transcript(
    scan_id: str,
    after: int = 0,
    store: PortalStore = Depends(get_store),
    service: ScanService = Depends(get_service),
    _user: User = Depends(get_current_user),
) -> TranscriptOut:
    """Console ao vivo: eventos dos agentes desde a linha ``after``."""
    scan = store.get_scan(scan_id)
    if scan is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "scan nao encontrado")
    events, cursor = service.transcript(scan, after=max(0, after))
    return TranscriptOut(events=events, cursor=cursor)


@router.post("/scans/{scan_id}/interrupt", status_code=status.HTTP_202_ACCEPTED)
def scan_interrupt(
    scan_id: str,
    store: PortalStore = Depends(get_store),
    service: ScanService = Depends(get_service),
    _user: User = Depends(get_current_user),
) -> dict[str, bool]:
    """Pede a parada do scan entre turnos (o motor respeita no proximo turno)."""
    scan = store.get_scan(scan_id)
    if scan is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "scan nao encontrado")
    service.request_interrupt(scan)
    return {"ok": True}


@router.post("/scans/{scan_id}/message", status_code=status.HTTP_202_ACCEPTED)
def scan_message(
    scan_id: str,
    body: MessageIn,
    store: PortalStore = Depends(get_store),
    service: ScanService = Depends(get_service),
    _user: User = Depends(get_current_user),
) -> dict[str, bool]:
    """Injeta uma mensagem do analista no agente (cockpit)."""
    scan = store.get_scan(scan_id)
    if scan is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "scan nao encontrado")
    service.send_message(scan, body.text.strip())
    return {"ok": True}


@router.get("/scans/{scan_id}/findings", response_model=list[FindingOut])
def scan_findings(
    scan_id: str,
    store: PortalStore = Depends(get_store),
    service: ScanService = Depends(get_service),
    _user: User = Depends(get_current_user),
) -> list[FindingOut]:
    scan = store.get_scan(scan_id)
    if scan is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "scan nao encontrado")
    return [
        FindingOut(
            id=f.id,
            title=f.title,
            severity=f.severity.value,
            cvss=f.cvss,
            owasp=f.owasp,
            status=f.status.value,
            description=f.description,
            poc=f.poc,
        )
        for f in service.load_findings(scan)
    ]


@router.get("/scans/{scan_id}/report")
def scan_report(
    scan_id: str,
    format: str = "md",
    store: PortalStore = Depends(get_store),
    service: ScanService = Depends(get_service),
    _user: User = Depends(get_current_user),
) -> Response:
    scan = store.get_scan(scan_id)
    if scan is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "scan nao encontrado")
    fmt = format.lower()
    if fmt not in EXPORT_FORMATS:
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            f"formato invalido: {format!r} (use um de {', '.join(EXPORT_FORMATS)})",
        )
    data = export(service.load_findings(scan), fmt)
    filename = f"anubis-{scan.id}.{_EXT[fmt]}"
    return Response(
        content=data,
        media_type=_CONTENT_TYPE.get(fmt, "application/octet-stream"),
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
