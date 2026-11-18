"""Tool `finish` - encerra o trabalho do agente.

Além do resumo, o agente pode anexar os findings que conseguiu *provar* durante a
tarefa. Cada finding é materializado como :class:`~anubis.graph.models.Finding` no
contexto do scan (o recorder dedicado/`finding_recorder` entra em fases futuras).
"""

from __future__ import annotations

import uuid
from typing import Any

from anubis.graph.models import Finding, Severity, VerificationStatus
from anubis.tools.base import tool
from anubis.tools.context import current_context

_VALID_SEVERITIES = {s.value for s in Severity}


@tool("finish", "Encerra a execução do agente com um resumo e os findings provados.")
def finish(summary: str, findings: list[dict[str, Any]] | None = None) -> str:
    ctx = current_context()
    recorded = 0
    for i, raw in enumerate(findings or [], start=1):
        if not isinstance(raw, dict):
            continue
        sev = str(raw.get("severity", "info")).lower()
        severity = Severity(sev) if sev in _VALID_SEVERITIES else Severity.INFO
        ctx.add_finding(
            Finding(
                id=str(raw.get("id") or f"F-{uuid.uuid4().hex[:8]}"),
                title=str(raw.get("title") or f"finding {i}"),
                severity=severity,
                cvss=raw.get("cvss"),
                owasp=raw.get("owasp"),
                description=str(raw.get("description", "")),
                poc=str(raw.get("poc", "")),
                status=VerificationStatus.UNVERIFIED,
            )
        )
        recorded += 1
    return f"[finish] {summary.strip()} (findings registrados: {recorded})"
