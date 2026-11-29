"""Testes mínimos do esqueleto - garantem que a estrutura importa e é coerente."""

from __future__ import annotations

import anubis
from anubis.agents.roles import ROLE_TOOLS, Role
from anubis.graph.models import Finding, Severity, VerificationStatus


def test_version() -> None:
    assert anubis.__version__


def test_every_role_has_tools() -> None:
    for role in Role:
        assert ROLE_TOOLS.get(role), f"papel sem tools: {role}"


def test_finding_defaults_unverified() -> None:
    f = Finding(id="F-1", title="teste", severity=Severity.HIGH)
    assert f.status is VerificationStatus.UNVERIFIED
    assert f.evidence_ids == []
