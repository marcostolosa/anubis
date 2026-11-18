"""Camada ⑤ — modelos do dual-graph (assets + exploration) e findings.

- asset graph: o que existe (hosts, serviços, endpoints, params, credenciais).
- exploration graph: o que foi tentado e por quê (intents, resultados, cobertura).
Findings ligam-se a evidência capturada pelo proxy (anubis.proxy).
"""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum

from pydantic import BaseModel, Field


def _now() -> datetime:
    return datetime.now(timezone.utc)


class AssetKind(str, Enum):
    HOST = "host"
    SERVICE = "service"
    ENDPOINT = "endpoint"
    PARAM = "param"
    CREDENTIAL = "credential"
    FINDING = "finding"


class Asset(BaseModel):
    """Nó do asset graph."""

    id: str
    kind: AssetKind
    value: str
    attributes: dict[str, str] = Field(default_factory=dict)
    in_scope: bool = True
    created_at: datetime = Field(default_factory=_now)


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class VerificationStatus(str, Enum):
    UNVERIFIED = "unverified"
    VERIFIED = "verified"          # só com evidência vinculada + PoC
    REPRODUCIBLE = "reproducible"  # retester confirmou
    FIXED = "fixed"
    CANNOT_CONFIRM = "cannot_confirm"


class Finding(BaseModel):
    """Finding com scoring e evidência (camada ⑦)."""

    id: str
    title: str
    severity: Severity
    cvss: float | None = None
    owasp: str | None = None  # ex.: "A01:2021"
    description: str = ""
    poc: str = ""
    evidence_ids: list[str] = Field(default_factory=list)  # refs no proxy
    status: VerificationStatus = VerificationStatus.UNVERIFIED
    created_at: datetime = Field(default_factory=_now)
