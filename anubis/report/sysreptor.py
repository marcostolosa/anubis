"""Mapeia findings salvos para o JSON de importação do SysReptor."""

from __future__ import annotations

import json
import re
from collections.abc import Sequence

from anubis.graph.models import Finding
from anubis.report.scoring import score_from_vector


def export_findings(findings: Sequence[Finding]) -> bytes:
    """Serializa os findings como rascunhos para ``reptor finding``."""
    payload = [_to_finding(finding) for finding in findings]
    return (json.dumps(payload, ensure_ascii=False, indent=2) + "\n").encode("utf-8")


def _to_finding(finding: Finding) -> dict[str, object]:
    vector = (finding.cvss_vector or "").strip()
    has_vector = vector.startswith("CVSS:3.1/") and score_from_vector(vector) is not None
    metadata = [
        f"ID no 4NUB15: {finding.id}",
        f"Severidade no 4NUB15: {finding.severity.value}",
        f"Verificação no 4NUB15: {finding.status.value}",
    ]
    if finding.cvss is not None and not has_vector:
        metadata.append(f"Pontuação CVSS no 4NUB15: {finding.cvss:g}")
    if finding.evidence_ids:
        metadata.append(f"IDs de evidência: {', '.join(finding.evidence_ids)}")
    for artifact in finding.evidence_artifacts:
        metadata.append(f"Arquivo de evidência: {artifact.name} (SHA-256: {artifact.sha256})")
    metadata_block = "### Metadados 4NUB15\n\n" + "\n".join(f"- {line}" for line in metadata)
    data = {
        "title": finding.title,
        "description": "\n\n".join(filter(None, (finding.description, metadata_block))),
        "severity": finding.severity.value,
        "cvss": vector if has_vector else "n/a",
    }
    optional = {
        "summary": finding.summary,
        "recommendation": finding.recommendation,
        "references": finding.references,
        "affected_components": finding.affected_components,
    }
    category = re.fullmatch(r"(A(?:0[1-9]|10))[:_]2021", finding.owasp or "")
    if category:
        data["owasp_top10_2021"] = f"{category[1]}_2021"
    return {"status": "in-progress", "data": data | {k: v for k, v in optional.items() if v}}
