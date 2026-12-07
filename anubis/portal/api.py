"""Rotas da API do portal (prefixo ``/api``)."""

from __future__ import annotations

import os
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, File, HTTPException, Response, UploadFile, status
from fastapi.responses import FileResponse

from anubis.graph.models import Finding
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
    CaidoConfig,
    Engagement,
    LLMConfig,
    LLMProvider,
    Role,
    ScanRun,
    ScanStatus,
    SysReptorConfig,
    User,
)
from anubis.portal.schemas import (
    ArtifactsOut,
    AssetOut,
    CaidoConfigIn,
    CaidoConfigOut,
    DiscoveriesOut,
    EngagementIn,
    FindingBriefOut,
    FindingOut,
    FlowDetailOut,
    FlowListOut,
    LLMConfigIn,
    LLMConfigOut,
    LLMTestResult,
    LoginRequest,
    MemoryOut,
    MessageIn,
    RegisterRequest,
    ScanIn,
    SkillContentIn,
    SkillSource,
    SkillSummary,
    SkillValidateResult,
    SourceUploadOut,
    SysReptorConfigIn,
    SysReptorConfigOut,
    SysReptorDesign,
    SysReptorOptionsOut,
    SysReptorPushResult,
    SysReptorTemplate,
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
            token_set=False,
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
        token_set=bool(cfg.subscription_token),
        updated_at=cfg.updated_at,
    )


def _merge_llm_config(body: LLMConfigIn, existing: LLMConfig | None) -> LLMConfig:
    """Monta a config a partir do corpo, preservando a key guardada se o corpo nao traz uma."""
    new_key = body.api_key.strip() if body.api_key else None
    effective_key = new_key or (existing.api_key if existing else None)
    new_token = body.subscription_token.strip() if body.subscription_token else None
    effective_token = new_token or (existing.subscription_token if existing else None)
    return LLMConfig(
        provider=body.provider,
        model=body.model.strip(),
        fallback_models=[m.strip() for m in body.fallback_models if m.strip()],
        api_base=(body.api_base or "").strip() or None,
        api_key=effective_key,
        subscription_token=effective_token,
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


# -- editor de skills ------------------------------------------------------
@router.get("/skills", response_model=list[SkillSummary])
def list_skills_route(_user: User = Depends(get_current_user)) -> list[SkillSummary]:
    """Lista as skills (name, familia, descricao) para o editor."""
    from anubis.skills.loader import list_skills as _list_skills

    return [
        SkillSummary(name=s.name, family=s.family, description=s.description)
        for s in _list_skills()
    ]


@router.get("/skills/{name}/source", response_model=SkillSource)
def get_skill_source_route(
    name: str, _user: User = Depends(get_current_user)
) -> SkillSource:
    """Devolve o SKILL.md bruto para edicao."""
    from anubis.skills.loader import skill_source

    try:
        content = skill_source(name)
    except KeyError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"skill nao encontrada: {name}") from exc
    return SkillSource(name=name, content=content)


@router.post("/skills/validate", response_model=SkillValidateResult)
def validate_skill_route(
    body: SkillContentIn, _admin: User = Depends(require_admin)
) -> SkillValidateResult:
    """Valida o conteudo de um SKILL.md sem salvar."""
    from anubis.skills.loader import validate_source

    error = validate_source(body.content)
    return SkillValidateResult(ok=error is None, error=error)


@router.put("/skills/{name}/source", response_model=SkillValidateResult)
def save_skill_route(
    name: str, body: SkillContentIn, _admin: User = Depends(require_admin)
) -> SkillValidateResult:
    """Salva o SKILL.md (so admin; valida antes - nao salva se quebrado)."""
    from anubis.skills.loader import save_skill_source

    try:
        save_skill_source(name, body.content)
    except KeyError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"skill nao encontrada: {name}") from exc
    except ValueError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc)) from exc
    return SkillValidateResult(ok=True, error=None)


# -- config do SysReptor ---------------------------------------------------
# Endpoint padrao do SysReptor no docker: ja vem preenchido no portal para o
# usuario so colar o token e escolher o template. Sobrescrevivel por env.
_DEFAULT_SYSREPTOR_URL = os.environ.get(
    "ANUBIS_PORTAL_SYSREPTOR_URL", "http://host.docker.internal:8070"
)


def _sysreptor_out(cfg: SysReptorConfig | None) -> SysReptorConfigOut:
    if cfg is None or not cfg.base_url:
        return SysReptorConfigOut(
            base_url=_DEFAULT_SYSREPTOR_URL,
            design_id=cfg.design_id if cfg else "",
            finding_template_id=cfg.finding_template_id if cfg else "",
            configured=bool(cfg and cfg.configured),
            token_set=bool(cfg and cfg.token),
            updated_at=cfg.updated_at if cfg else None,
        )
    return SysReptorConfigOut(
        base_url=cfg.base_url,
        design_id=cfg.design_id,
        finding_template_id=cfg.finding_template_id,
        configured=cfg.configured,
        token_set=bool(cfg.token),
        updated_at=cfg.updated_at,
    )


@router.get("/settings/sysreptor", response_model=SysReptorConfigOut)
def get_sysreptor_settings(
    store: PortalStore = Depends(get_store),
    _user: User = Depends(get_current_user),
) -> SysReptorConfigOut:
    return _sysreptor_out(store.get_sysreptor_config())


@router.post("/settings/sysreptor/options", response_model=SysReptorOptionsOut)
def list_sysreptor_options(
    body: SysReptorConfigIn,
    store: PortalStore = Depends(get_store),
    _admin: User = Depends(require_admin),
) -> SysReptorOptionsOut:
    """Lista designs e finding templates do SysReptor para o operador escolher.

    Faz as duas chamadas da API (``projecttypes`` e ``findingtemplates``) com o
    token informado (ou o ja salvo) e devolve as duas listas num unico retorno.
    """
    from anubis.report.sysreptor_client import SysReptorClient, SysReptorError

    existing = store.get_sysreptor_config()
    token = (body.token or "").strip() or (existing.token if existing else "")
    base = (
        body.base_url.strip() or (existing.base_url if existing else "") or _DEFAULT_SYSREPTOR_URL
    )
    if not token:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY, "informe o token do SysReptor."
        )
    client = SysReptorClient(base, token, "")
    try:
        designs = client.list_designs()
        templates = client.list_templates()
    except SysReptorError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc)) from exc
    return SysReptorOptionsOut(
        designs=[SysReptorDesign(**d) for d in designs],
        templates=[SysReptorTemplate(**t) for t in templates],
    )


@router.put("/settings/sysreptor", response_model=SysReptorConfigOut)
def put_sysreptor_settings(
    body: SysReptorConfigIn,
    store: PortalStore = Depends(get_store),
    _admin: User = Depends(require_admin),
) -> SysReptorConfigOut:
    """Admin configura e valida a conexao com o SysReptor (token nunca volta)."""
    from anubis.report.sysreptor_client import SysReptorClient, SysReptorError

    existing = store.get_sysreptor_config()
    token = (body.token or "").strip() or (existing.token if existing else "")
    base = (
        body.base_url.strip() or (existing.base_url if existing else "") or _DEFAULT_SYSREPTOR_URL
    )
    design = body.design_id.strip()
    if not design or not token:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            "informe o token e o design (template) do SysReptor.",
        )
    template_id = body.finding_template_id.strip()
    try:
        SysReptorClient(base, token, design).test()
    except SysReptorError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc)) from exc
    cfg = SysReptorConfig(
        base_url=base,
        token=token,
        design_id=design,
        finding_template_id=template_id,
        configured=True,
        updated_at=datetime.now(UTC),
    )
    return _sysreptor_out(store.set_sysreptor_config(cfg))


def _caido_out(cfg: CaidoConfig | None) -> CaidoConfigOut:
    if cfg is None:
        return CaidoConfigOut(
            enabled=False, configured=False, key_set=False, pat_set=False, updated_at=None
        )
    return CaidoConfigOut(
        enabled=cfg.enabled,
        configured=cfg.configured,
        key_set=bool(cfg.registration_key),
        pat_set=bool(cfg.pat),
        updated_at=cfg.updated_at,
    )


@router.get("/settings/caido", response_model=CaidoConfigOut)
def get_caido_settings(
    store: PortalStore = Depends(get_store),
    _user: User = Depends(get_current_user),
) -> CaidoConfigOut:
    return _caido_out(store.get_caido_config())


@router.put("/settings/caido", response_model=CaidoConfigOut)
def put_caido_settings(
    body: CaidoConfigIn,
    store: PortalStore = Depends(get_store),
    _admin: User = Depends(require_admin),
) -> CaidoConfigOut:
    """Admin liga/desliga o Caido como proxy de evidencia (chaves nunca voltam).

    Sem chaves (ou desabilitado) o proxy padrao e o mitmproxy in-sandbox.
    """
    existing = store.get_caido_config()
    key = (body.registration_key or "").strip() or (existing.registration_key if existing else "")
    pat = (body.pat or "").strip() or (existing.pat if existing else "")
    cfg = CaidoConfig(
        enabled=body.enabled, registration_key=key, pat=pat, updated_at=datetime.now(UTC)
    )
    return _caido_out(store.set_caido_config(cfg))


@router.post("/scans/{scan_id}/sysreptor", response_model=SysReptorPushResult)
def push_scan_to_sysreptor(
    scan_id: str,
    store: PortalStore = Depends(get_store),
    service: ScanService = Depends(get_service),
    _user: User = Depends(get_current_user),
) -> SysReptorPushResult:
    """Cria um projeto no SysReptor (design configurado) e sobe os findings do scan."""
    from anubis.report.sysreptor_client import SysReptorError

    scan = store.get_scan(scan_id)
    if scan is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "scan nao encontrado")
    try:
        url, count = service.push_to_sysreptor(scan)
    except SysReptorError as exc:
        # Falha ao falar com o SysReptor (rede/auth/campo) = erro de gateway upstream.
        # SysReptorError herda de RuntimeError, entao precisa vir ANTES do ramo abaixo.
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, str(exc)) from exc
    except RuntimeError as exc:
        # Pre-condicao do cliente (ex.: "SysReptor nao configurado") = bad request.
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc
    return SysReptorPushResult(url=url, count=count)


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
    engagement = Engagement(
        name=body.name.strip(),
        roe=roe,
        objective=body.objective.strip(),
        created_by=user.id,
    )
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


@router.put("/engagements/{engagement_id}", response_model=Engagement)
def update_engagement(
    engagement_id: str,
    body: EngagementIn,
    store: PortalStore = Depends(get_store),
    _user: User = Depends(get_current_user),
) -> Engagement:
    """Edita um engajamento (ex.: corrigir a janela da RoE que estava bloqueando)."""
    existing = store.get_engagement(engagement_id)
    if existing is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "engajamento nao encontrado")
    roe = body.roe.to_roe()
    reason = validate_roe(roe)
    if reason is not None:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, reason)
    updated = existing.model_copy(
        update={"name": body.name.strip(), "roe": roe, "objective": body.objective.strip()}
    )
    return store.add_engagement(updated)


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
    source_path = (body.source_path or "").strip() or None
    scan = ScanRun(
        engagement_id=engagement.id,
        target=body.target.strip(),
        scan_mode=body.scan_mode,
        objective=body.objective.strip(),
        source_path=source_path,
        created_by=user.id,
        status=ScanStatus.QUEUED,
    )
    store.add_scan(scan)
    service.launch(engagement, scan)
    return scan


@router.post(
    "/scans/{scan_id}/resume",
    response_model=ScanRun,
    status_code=status.HTTP_202_ACCEPTED,
)
def resume_scan(
    scan_id: str,
    store: PortalStore = Depends(get_store),
    service: ScanService = Depends(get_service),
    user: User = Depends(get_current_user),
) -> ScanRun:
    """Continua um engajamento: novo run semeado com o grafo e o checkpoint do anterior.

    Retoma de onde o run pai parou (credenciais/acessos/superficie ja descobertos) rumo
    ao objetivo, sem refazer o recon. O motor carrega o dual-graph do pai e injeta o
    checkpoint do time (consultavel pelos agentes via `recall`).
    """
    prior = store.get_scan(scan_id)
    if prior is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "scan nao encontrado")
    engagement = store.get_engagement(prior.engagement_id)
    if engagement is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "engajamento nao encontrado")
    # RoE revalidada: nao continua um engajamento fora do escopo/janela.
    reason = authorize_target(engagement.roe, prior.target)
    if reason is not None:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, f"autorizacao negada: {reason}")
    scan = ScanRun(
        engagement_id=engagement.id,
        target=prior.target,
        scan_mode=prior.scan_mode,
        objective=prior.objective,
        source_path=prior.source_path,
        resumed_from=prior.id,
        created_by=user.id,
        status=ScanStatus.QUEUED,
    )
    store.add_scan(scan)
    service.launch(engagement, scan)
    return scan


@router.post("/source/upload", response_model=SourceUploadOut)
async def upload_source(
    file: UploadFile = File(...),
    service: ScanService = Depends(get_service),
    _user: User = Depends(get_current_user),
) -> SourceUploadOut:
    """Recebe um .zip de codigo-fonte (whitebox) e devolve o caminho extraido."""
    data = await file.read()
    if len(data) > 200 * 1024 * 1024:
        raise HTTPException(status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, "arquivo acima de 200 MB")
    try:
        path, count = service.store_source_zip(data)
    except ValueError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc)) from exc
    if count == 0:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "zip vazio ou sem arquivos")
    return SourceUploadOut(source_path=path, files=count)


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
    service.send_message(scan, body.text.strip(), to=(body.to or "master").strip() or "master")
    return {"ok": True}


@router.get("/scans/{scan_id}/discoveries", response_model=DiscoveriesOut)
def scan_discoveries(
    scan_id: str,
    store: PortalStore = Depends(get_store),
    service: ScanService = Depends(get_service),
    _user: User = Depends(get_current_user),
) -> DiscoveriesOut:
    """Descobertas do run: assets (hosts/portas/endpoints) + notas do agente."""
    scan = store.get_scan(scan_id)
    if scan is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "scan nao encontrado")
    assets, notes = service.discoveries(scan)
    return DiscoveriesOut(
        assets=[
            AssetOut(kind=a.kind.value, value=a.value, attributes=a.attributes) for a in assets
        ],
        notes=notes,
    )


@router.get("/scans/{scan_id}/memory", response_model=MemoryOut)
def scan_memory(
    scan_id: str,
    store: PortalStore = Depends(get_store),
    service: ScanService = Depends(get_service),
    _user: User = Depends(get_current_user),
) -> MemoryOut:
    """Memoria do alvo: diff dos findings deste run com o ultimo teste anterior."""
    scan = store.get_scan(scan_id)
    if scan is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "scan nao encontrado")
    prior, diff = service.findings_memory(scan)

    def _brief(items: list[Finding]) -> list[FindingBriefOut]:
        return [
            FindingBriefOut(title=f.title, severity=f.severity.value, status=f.status.value)
            for f in items
        ]

    return MemoryOut(
        previous_scan_id=prior.id if prior is not None else None,
        previous_date=prior.created_at.date().isoformat() if prior is not None else None,
        fixed=_brief(diff.fixed),
        still_open=_brief(diff.still_open),
        new=_brief(diff.new),
    )


@router.get("/scans/{scan_id}/artifacts", response_model=ArtifactsOut)
def scan_artifacts(
    scan_id: str,
    store: PortalStore = Depends(get_store),
    service: ScanService = Depends(get_service),
    _user: User = Depends(get_current_user),
) -> ArtifactsOut:
    """Artefatos do run: prints de PoC + flows do proxy de evidencia."""
    scan = store.get_scan(scan_id)
    if scan is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "scan nao encontrado")
    return ArtifactsOut.model_validate(service.list_artifacts(scan))


@router.get("/scans/{scan_id}/artifacts/{name}")
def scan_artifact_file(
    scan_id: str,
    name: str,
    store: PortalStore = Depends(get_store),
    service: ScanService = Depends(get_service),
    _user: User = Depends(get_current_user),
) -> FileResponse:
    """Serve um print de evidencia (imagem). Auth obrigatoria; guard anti-traversal."""
    scan = store.get_scan(scan_id)
    if scan is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "scan nao encontrado")
    path = service.artifact_file(scan, name)
    if path is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "artefato nao encontrado")
    return FileResponse(path, media_type="image/png", filename=path.name)


@router.get("/scans/{scan_id}/flows", response_model=FlowListOut)
def scan_flows(
    scan_id: str,
    store: PortalStore = Depends(get_store),
    service: ScanService = Depends(get_service),
    _user: User = Depends(get_current_user),
) -> FlowListOut:
    """Historico HTTP capturado pelo proxy de evidencia (Caido ou mitmproxy)."""
    scan = store.get_scan(scan_id)
    if scan is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "scan nao encontrado")
    return FlowListOut.model_validate(service.list_flows(scan))


@router.get("/scans/{scan_id}/flows/{index}", response_model=FlowDetailOut)
def scan_flow_detail(
    scan_id: str,
    index: int,
    store: PortalStore = Depends(get_store),
    service: ScanService = Depends(get_service),
    _user: User = Depends(get_current_user),
) -> FlowDetailOut:
    """Requisicao e resposta completas de um flow (headers + corpos)."""
    scan = store.get_scan(scan_id)
    if scan is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "scan nao encontrado")
    detail = service.flow_detail(scan, index)
    if detail is None:
        raise HTTPException(
            status.HTTP_404_NOT_FOUND,
            "detalhe do flow indisponivel (sem captura com corpos para este run)",
        )
    return FlowDetailOut.model_validate(detail)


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
            cvss_vector=f.cvss_vector,
            owasp=f.owasp,
            status=f.status.value,
            description=f.description,
            recommendation=f.recommendation,
            poc=f.poc,
            affected_components=f.affected_components,
            evidence_ids=f.evidence_ids,
            references=f.references,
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
