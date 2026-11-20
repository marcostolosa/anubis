"""Camada ⑤ - modelos do dual-graph (assets + exploration) e findings.

- asset graph: o que existe (hosts, serviços, endpoints, params, credenciais).
- exploration graph: o que foi tentado e por quê (intents, resultados, cobertura).
Findings ligam-se a evidência capturada pelo proxy (anubis.proxy).
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field


def _now() -> datetime:
    return datetime.now(UTC)


class AssetKind(StrEnum):
    HOST = "host"
    SERVICE = "service"
    ENDPOINT = "endpoint"
    PARAM = "param"
    CREDENTIAL = "credential"
    FINDING = "finding"


class Asset(BaseModel):
    """No do asset graph."""

    id: str
    kind: AssetKind
    value: str
    attributes: dict[str, str] = Field(default_factory=dict)
    in_scope: bool = True
    created_at: datetime = Field(default_factory=_now)


class AssetEdge(BaseModel):
    """Aresta dirigida do asset graph (ex.: host -has_service-> service)."""

    source: str  # Asset.id de origem
    target: str  # Asset.id de destino
    relation: str = "related"
    attributes: dict[str, str] = Field(default_factory=dict)
    created_at: datetime = Field(default_factory=_now)


class IntentStatus(StrEnum):
    """Ciclo de vida de um intent no exploration graph."""

    PENDING = "pending"        # criado, ainda nao despachado
    DISPATCHED = "dispatched"  # atribuido a um agente
    IN_PROGRESS = "in_progress"
    DONE = "done"
    FAILED = "failed"
    SKIPPED = "skipped"        # cancelado/parado


class Intent(BaseModel):
    """No do exploration graph: o que foi planejado e por que."""

    id: str
    role: str                  # recon | exploit | post_exploit | ...
    objective: str
    target: str = ""           # valor ou Asset.id alvo deste intent
    status: IntentStatus = IntentStatus.PENDING
    agent: str | None = None   # nome do agente que reivindicou o intent
    created_at: datetime = Field(default_factory=_now)
    updated_at: datetime = Field(default_factory=_now)


class AttemptOutcome(StrEnum):
    SUCCESS = "success"
    FAILURE = "failure"
    INCONCLUSIVE = "inconclusive"


class Attempt(BaseModel):
    """Resultado de uma tentativa (um agente executando um intent)."""

    id: str
    intent_id: str | None = None
    agent: str
    summary: str = ""
    outcome: AttemptOutcome = AttemptOutcome.INCONCLUSIVE
    asset_ids: list[str] = Field(default_factory=list)   # assets descobertos
    finding_ids: list[str] = Field(default_factory=list)  # findings provados
    created_at: datetime = Field(default_factory=_now)


class CoverageEntry(BaseModel):
    """Linha do coverage ledger: superficie/tecnica coberta ou pendente."""

    key: str                   # chave estavel (ex.: "recon:http://alvo")
    category: str = ""         # recon | exploit | post_exploit | ...
    target: str = ""
    covered: bool = False
    note: str = ""
    updated_at: datetime = Field(default_factory=_now)


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class VerificationStatus(StrEnum):
    UNVERIFIED = "unverified"
    VERIFIED = "verified"          # só com evidência vinculada + PoC
    REPRODUCIBLE = "reproducible"  # retester confirmou
    FIXED = "fixed"
    CANNOT_CONFIRM = "cannot_confirm"


class EvidenceArtifact(BaseModel):
    """Identidade de um arquivo de evidência conferido localmente."""

    name: str
    sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    size_bytes: int = Field(ge=0)


class ReviewVerdict(StrEnum):
    CONFIRMED = "confirmed"
    FIXED = "fixed"
    INCONCLUSIVE = "inconclusive"


class FindingReview(BaseModel):
    """Decisão manual registrada por um operador."""

    verdict: ReviewVerdict
    note: str = Field(min_length=1)
    recorded_at: datetime = Field(default_factory=_now)


class Finding(BaseModel):
    """Finding com scoring e evidência (camada ⑦)."""

    id: str
    title: str
    severity: Severity
    cvss: float | None = None
    cvss_vector: str | None = None
    owasp: str | None = None  # ex.: "A01:2021"
    summary: str = ""
    description: str = ""
    recommendation: str = ""
    affected_components: list[str] = Field(default_factory=list)
    references: list[str] = Field(default_factory=list)
    poc: str = ""
    evidence_ids: list[str] = Field(default_factory=list)  # refs no proxy
    evidence_artifacts: list[EvidenceArtifact] = Field(default_factory=list)
    reviews: list[FindingReview] = Field(default_factory=list)
    status: VerificationStatus = VerificationStatus.UNVERIFIED
    created_at: datetime = Field(default_factory=_now)


_VALID_SEVERITIES = {s.value for s in Severity}


def build_finding(raw: dict[str, Any], index: int = 1) -> Finding:
    """Materializa um :class:`Finding` a partir do dict bruto de uma tool.

    Compartilhado por ``finish`` e ``agent_finish`` para normalizar severidade e
    gerar id estavel. Severidade invalida vira ``INFO``.
    """
    sev = str(raw.get("severity", "info")).lower()
    severity = Severity(sev) if sev in _VALID_SEVERITIES else Severity.INFO
    return Finding(
        id=str(raw.get("id") or f"F-{uuid.uuid4().hex[:8]}"),
        title=str(raw.get("title") or f"finding {index}"),
        severity=severity,
        cvss=raw.get("cvss"),
        owasp=raw.get("owasp"),
        description=str(raw.get("description", "")),
        poc=str(raw.get("poc", "")),
        status=VerificationStatus.UNVERIFIED,
    )
