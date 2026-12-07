"""DTOs de entrada e saida da API do portal (pydantic)."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field

from anubis.portal.models import LLMProvider, RoE, Role, ScanMode


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=120)
    password: str = Field(min_length=1, max_length=1024)


class RegisterRequest(BaseModel):
    username: str = Field(min_length=3, max_length=120)
    password: str = Field(min_length=8, max_length=1024)
    role: Role = Role.CONSULTOR


class UserOut(BaseModel):
    id: str
    username: str
    role: Role
    created_at: datetime


class TokenResponse(BaseModel):
    token: str
    user: UserOut


class RoEIn(BaseModel):
    client: str = Field(min_length=1, max_length=200)
    in_scope: list[str] = Field(min_length=1)
    out_of_scope: list[str] = Field(default_factory=list)
    window: str | None = None
    timezone: str = "UTC"
    authorized_by: str = Field(min_length=1, max_length=200)
    #: Decisao do analista na criacao do engajamento: deixa um IP interno RFC1918
    #: pivotado a partir do alvo entrar no escopo em runtime. Assim o motor nao
    #: precisa perguntar de novo durante o scan. Default True (comportamento atual).
    expand_on_pivot: bool = True

    def to_roe(self) -> RoE:
        return RoE(
            client=self.client.strip(),
            in_scope=[s.strip() for s in self.in_scope if s.strip()],
            out_of_scope=[s.strip() for s in self.out_of_scope if s.strip()],
            window=self.window.strip() if self.window else None,
            timezone=self.timezone.strip() or "UTC",
            authorized_by=self.authorized_by.strip(),
            expand_on_pivot=self.expand_on_pivot,
        )


class EngagementIn(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    roe: RoEIn
    objective: str = Field("", max_length=500)


class ScanIn(BaseModel):
    target: str = Field(min_length=1, max_length=2048)
    scan_mode: ScanMode = ScanMode.BALANCED
    #: Objetivo especifico deste scan; vazio usa o objetivo do engajamento.
    objective: str = Field("", max_length=500)
    #: Codigo-fonte do alvo (whitebox): caminho no host/container acessivel ao portal,
    #: ou o caminho devolvido por POST /source/upload (.zip extraido). Vazio = blackbox.
    source_path: str | None = Field(None, max_length=4096)


class SourceUploadOut(BaseModel):
    """Resultado do upload do codigo-fonte (.zip) para teste whitebox."""

    source_path: str
    files: int


class FindingOut(BaseModel):
    id: str
    title: str
    severity: str
    cvss: float | None = None
    cvss_vector: str | None = None
    owasp: str | None = None
    status: str
    description: str = ""
    recommendation: str = ""
    poc: str = ""
    #: Proveniencia (O-007): alvo afetado, refs de evidencia e referencias externas.
    affected_components: list[str] = Field(default_factory=list)
    evidence_ids: list[str] = Field(default_factory=list)
    references: list[str] = Field(default_factory=list)


class LLMConfigIn(BaseModel):
    """Entrada ao salvar/testar a config de LLM.

    ``api_key`` vazio no PUT mantem a key ja guardada (nao apaga). O cliente nunca
    recebe a key de volta - so o flag ``api_key_set`` em :class:`LLMConfigOut`.
    """

    provider: LLMProvider = LLMProvider.OPENROUTER
    model: str = Field("", max_length=200)
    fallback_models: list[str] = Field(default_factory=list, max_length=10)
    api_base: str | None = Field(None, max_length=500)
    api_key: str | None = Field(None, max_length=4096)
    #: Token de assinatura (Claude via `claude setup-token`). Vazio mantem o guardado.
    subscription_token: str | None = Field(None, max_length=4096)
    language: str = Field("pt-BR", max_length=20)


class LLMConfigOut(BaseModel):
    """Status da config de LLM, sem jamais expor a API key."""

    provider: LLMProvider
    model: str
    fallback_models: list[str]
    api_base: str | None
    language: str
    configured: bool
    api_key_set: bool
    #: Ha um token de assinatura guardado (Claude). Nunca expoe o valor.
    token_set: bool = False
    updated_at: datetime | None


class LLMTestResult(BaseModel):
    ok: bool
    message: str


class SysReptorConfigIn(BaseModel):
    base_url: str = Field("", max_length=500)
    token: str | None = Field(None, max_length=4096)
    design_id: str = Field("", max_length=100)
    finding_template_id: str = Field("", max_length=100)


class SysReptorConfigOut(BaseModel):
    base_url: str
    design_id: str
    finding_template_id: str = ""
    configured: bool
    token_set: bool
    updated_at: datetime | None


class CaidoConfigIn(BaseModel):
    enabled: bool = False
    registration_key: str | None = Field(None, max_length=200)
    pat: str | None = Field(None, max_length=400)


class CaidoConfigOut(BaseModel):
    enabled: bool
    configured: bool
    key_set: bool
    pat_set: bool
    updated_at: datetime | None


class SysReptorPushResult(BaseModel):
    url: str
    count: int


class SysReptorDesign(BaseModel):
    id: str
    name: str
    scope: str = ""


class SysReptorTemplate(BaseModel):
    id: str
    name: str
    tags: str = ""


class SysReptorOptionsOut(BaseModel):
    """Opcoes do SysReptor para o operador escolher: designs + finding templates."""

    designs: list[SysReptorDesign]
    templates: list[SysReptorTemplate]


class TranscriptOut(BaseModel):
    """Lote de eventos do console ao vivo + cursor para a proxima leitura."""

    events: list[dict[str, Any]]
    cursor: int


class MessageIn(BaseModel):
    """Mensagem do analista injetada no agente durante o run."""

    text: str = Field(min_length=1, max_length=4000)
    #: Destino: "master" (orchestrator), "todos"/"all", ou o nome de um agente.
    to: str = Field("master", max_length=80)


class ArtifactScreenshot(BaseModel):
    """Um print de evidencia capturado no run."""

    name: str
    bytes: int


class ArtifactFlows(BaseModel):
    """Resumo do trafego capturado pelo proxy de evidencia (mitmproxy)."""

    count: int
    bytes: int


class ArtifactsOut(BaseModel):
    """Artefatos do run: prints de PoC + flows do proxy de evidencia."""

    screenshots: list[ArtifactScreenshot] = Field(default_factory=list)
    flows: ArtifactFlows


class FlowSummary(BaseModel):
    """Uma requisicao no historico do proxy de evidencia."""

    index: int
    method: str = ""
    url: str = ""
    status: int | None = None
    req_len: int = 0
    resp_len: int = 0
    content_type: str = ""


class FlowListOut(BaseModel):
    """Historico HTTP do run. ``has_detail`` = corpos disponiveis por indice."""

    flows: list[FlowSummary] = Field(default_factory=list)
    has_detail: bool = False


class FlowRequestOut(BaseModel):
    method: str
    url: str
    http_version: str = ""
    headers: list[list[str]] = Field(default_factory=list)
    body: str = ""
    body_truncated: bool = False


class FlowResponseOut(BaseModel):
    status: int
    reason: str = ""
    headers: list[list[str]] = Field(default_factory=list)
    body: str = ""
    body_truncated: bool = False


class FlowDetailOut(BaseModel):
    """Requisicao e resposta completas (headers + corpos) de um flow."""

    index: int
    request: FlowRequestOut
    response: FlowResponseOut | None = None


class SkillSummary(BaseModel):
    name: str
    family: str
    description: str


class SkillSource(BaseModel):
    name: str
    content: str


class SkillContentIn(BaseModel):
    content: str = Field(min_length=1, max_length=200_000)


class SkillValidateResult(BaseModel):
    ok: bool
    error: str | None = None


class AssetOut(BaseModel):
    kind: str
    value: str
    attributes: dict[str, str] = Field(default_factory=dict)


class DiscoveriesOut(BaseModel):
    """Descobertas do run: assets (hosts/portas/endpoints) + notas do agente."""

    assets: list[AssetOut]
    notes: list[str]


class FindingBriefOut(BaseModel):
    """Finding resumido para a memoria do alvo (titulo + severidade + status)."""

    title: str
    severity: str
    status: str


class MemoryOut(BaseModel):
    """Memoria do alvo: diff de findings deste run com o ultimo teste anterior."""

    previous_scan_id: str | None = None
    previous_date: str | None = None
    fixed: list[FindingBriefOut] = Field(default_factory=list)
    still_open: list[FindingBriefOut] = Field(default_factory=list)
    new: list[FindingBriefOut] = Field(default_factory=list)
