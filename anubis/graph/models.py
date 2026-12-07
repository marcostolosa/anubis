"""Camada ⑤ - modelos do dual-graph (assets + exploration) e findings.

- asset graph: o que existe (hosts, serviços, endpoints, params, credenciais).
- exploration graph: o que foi tentado e por quê (tarefas, resultados, cobertura).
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


class TarefaStatus(StrEnum):
    """Ciclo de vida de uma tarefa no exploration graph."""

    PENDING = "pending"        # criado, ainda nao despachado
    DISPATCHED = "dispatched"  # atribuido a um agente
    IN_PROGRESS = "in_progress"
    DONE = "done"
    FAILED = "failed"
    SKIPPED = "skipped"        # cancelado/parado


class Tarefa(BaseModel):
    """No do exploration graph: o que foi planejado e por que."""

    id: str
    role: str                  # recon | exploit | post_exploit | ...
    objective: str
    target: str = ""           # valor ou Asset.id alvo desta tarefa
    status: TarefaStatus = TarefaStatus.PENDING
    agent: str | None = None   # nome do agente que reivindicou a tarefa
    created_at: datetime = Field(default_factory=_now)
    updated_at: datetime = Field(default_factory=_now)
    depth: int = 0             # profundidade na cadeia de delegacao (raiz=0; filho=pai+1)


class AttemptOutcome(StrEnum):
    SUCCESS = "success"
    FAILURE = "failure"
    INCONCLUSIVE = "inconclusive"


class Attempt(BaseModel):
    """Resultado de uma tentativa (um agente executando uma tarefa)."""

    id: str
    tarefa_id: str | None = None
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
    custom_id: str | None = None  # identificador fixo (ex.: C01); vazio = auto no relatorio
    cwe: str | None = None  # ex.: "CWE-611"
    cve: list[str] = Field(default_factory=list)  # ex.: ["CVE-2024-1234"]
    cvss: float | None = None
    cvss_vector: str | None = None
    owasp: str | None = None  # ex.: "A01:2021"
    summary: str = ""
    description: str = ""
    impact: str = ""  # campo "Impacto" do relatorio
    recommendation: str = ""
    affected_components: list[str] = Field(default_factory=list)  # recurso afetado
    references: list[str] = Field(default_factory=list)
    poc: str = ""  # passos para reproducao (reproduction_steps no relatorio)
    evidence: str = ""  # evidencias em markdown (comandos/req/resp), alem dos evidence_ids
    evidence_ids: list[str] = Field(default_factory=list)  # refs no proxy
    evidence_artifacts: list[EvidenceArtifact] = Field(default_factory=list)
    reviews: list[FindingReview] = Field(default_factory=list)
    status: VerificationStatus = VerificationStatus.UNVERIFIED
    created_at: datetime = Field(default_factory=_now)


_VALID_SEVERITIES = {s.value for s in Severity}


def _as_str_list(value: Any) -> list[str]:
    """Normaliza um campo que pode vir como lista, string unica ou ausente."""
    if value is None:
        return []
    if isinstance(value, str):
        return [value] if value.strip() else []
    if isinstance(value, (list, tuple)):
        return [str(v) for v in value if str(v).strip()]
    return [str(value)]


def _normalize_cwe(value: Any) -> str | None:
    """Normaliza o CWE para ``CWE-<n>`` (aceita '89', 'CWE-89', 'cwe 89'); vazio -> None."""
    import re

    text = str(value or "").strip()
    if not text:
        return None
    match = re.search(r"\d+", text)
    return f"CWE-{match.group()}" if match else None


def build_finding(raw: dict[str, Any], index: int = 1) -> Finding:
    """Materializa um :class:`Finding` a partir do dict bruto de uma tool.

    Compartilhado por ``finish`` e ``agent_finish``. Normaliza severidade, gera id
    estavel e PRESERVA a proveniencia (alvo afetado, evidence_ids, referencias, vetor
    CVSS) que antes era descartada. Confianca (C-002): um finding so nasce ``VERIFIED``
    quando traz uma PROVA concreta - o PoC/reproducao. Evidencia vinculada (evidence_ids
    do proxy, ou artefato conferido) reforca, mas nao e obrigatoria: prova de privesc/RCE
    via shell nao gera evidence_id de proxy HTTP. Sem nenhum PoC o achado fica
    ``UNVERIFIED`` (hipotese nao comprovada).
    """
    sev = str(raw.get("severity", "info")).lower()
    severity = Severity(sev) if sev in _VALID_SEVERITIES else Severity.INFO
    poc = str(raw.get("poc", ""))
    custom_id = str(raw.get("custom_id") or "").strip()
    verified = bool(poc.strip())
    return Finding(
        id=str(raw.get("id") or f"F-{uuid.uuid4().hex[:8]}"),
        title=str(raw.get("title") or f"finding {index}"),
        severity=severity,
        custom_id=custom_id or None,
        cwe=_normalize_cwe(raw.get("cwe")),
        cve=_as_str_list(raw.get("cve")),
        cvss=raw.get("cvss"),
        cvss_vector=raw.get("cvss_vector"),
        owasp=raw.get("owasp"),
        description=str(raw.get("description", "")),
        impact=str(raw.get("impact", "")),
        recommendation=str(raw.get("recommendation") or raw.get("remediation") or ""),
        affected_components=_as_str_list(raw.get("affected_components") or raw.get("affected")),
        references=_as_str_list(raw.get("references")),
        poc=poc,
        evidence=str(raw.get("evidence", "")),
        evidence_ids=_as_str_list(raw.get("evidence_ids")),
        status=VerificationStatus.VERIFIED if verified else VerificationStatus.UNVERIFIED,
    )
