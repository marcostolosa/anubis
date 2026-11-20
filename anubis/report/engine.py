"""Camada ⑦ - motor de relatorios.

Consolida findings (com CVSS/OWASP e evidencia vinculada) e exporta em varios
formatos: SARIF 2.1.0, Markdown, JSON, CSV, PDF e JSON para SysReptor.

Uso tipico::

    data = export(findings, "sarif")
    Path("report.sarif").write_bytes(data)
"""

from __future__ import annotations

import csv
import io
import json
from collections.abc import Iterable, Sequence

from anubis.graph.models import Finding, Severity
from anubis.report.pdf import text_pdf
from anubis.report.scoring import severity_rank
from anubis.report.sysreptor import export_findings
from anubis.report.web import render_html

EXPORT_FORMATS = ("sarif", "md", "json", "csv", "pdf", "sysreptor", "html")
REPORT_SCHEMA = "4nub15.findings/v1"

#: Nivel SARIF por severidade (SARIF so tem error/warning/note).
_SARIF_LEVEL: dict[Severity, str] = {
    Severity.INFO: "note",
    Severity.LOW: "note",
    Severity.MEDIUM: "warning",
    Severity.HIGH: "error",
    Severity.CRITICAL: "error",
}


def sort_findings(findings: Iterable[Finding]) -> list[Finding]:
    """Ordena por severidade (mais grave primeiro), depois por titulo."""
    return sorted(findings, key=lambda f: (-severity_rank(f.severity), f.title.lower()))


def summarize(findings: Iterable[Finding]) -> dict[str, int]:
    """Contagem por severidade (chaves sao os valores de :class:`Severity`)."""
    counts = {sev.value: 0 for sev in Severity}
    for finding in findings:
        counts[finding.severity.value] += 1
    return counts


def export(findings: Iterable[Finding], fmt: str) -> bytes:
    """Exporta ``findings`` no formato pedido (bytes prontos para gravar)."""
    if fmt not in EXPORT_FORMATS:
        raise ValueError(f"formato invalido: {fmt!r} (use um de {EXPORT_FORMATS})")
    ordered = sort_findings(findings)
    if fmt == "json":
        return _to_json(ordered)
    if fmt == "csv":
        return _to_csv(ordered)
    if fmt == "sarif":
        return _to_sarif(ordered)
    if fmt == "md":
        return "\n".join(_md_lines(ordered)).encode("utf-8")
    if fmt == "sysreptor":
        return export_findings(ordered)
    if fmt == "html":
        return render_html(ordered)
    return text_pdf(_md_lines(ordered))


def _to_json(findings: Sequence[Finding]) -> bytes:
    payload = {
        "schema": REPORT_SCHEMA,
        "tool": "ANUBIS",
        "summary": summarize(findings),
        "findings": [f.model_dump(mode="json") for f in findings],
    }
    return json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")


def _to_csv(findings: Sequence[Finding]) -> bytes:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["id", "title", "severity", "cvss", "owasp", "status", "description"])
    for f in findings:
        writer.writerow([
            f.id,
            f.title,
            f.severity.value,
            "" if f.cvss is None else f.cvss,
            f.owasp or "",
            f.status.value,
            f.description,
        ])
    return buf.getvalue().encode("utf-8")


def _to_sarif(findings: Sequence[Finding]) -> bytes:
    results = [
        {
            "ruleId": f.owasp or f.id,
            "level": _SARIF_LEVEL[f.severity],
            "message": {"text": f.description or f.title},
            "properties": {
                "title": f.title,
                "severity": f.severity.value,
                "cvss": f.cvss,
                "status": f.status.value,
                "evidence_ids": f.evidence_ids,
                "evidence_artifacts": [
                    artifact.model_dump(mode="json") for artifact in f.evidence_artifacts
                ],
                "reviews": [review.model_dump(mode="json") for review in f.reviews],
            },
        }
        for f in findings
    ]
    doc = {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "ANUBIS",
                        "informationUri": "https://github.com/marcostolosa/anubis",
                        "rules": [],
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(doc, ensure_ascii=False, indent=2).encode("utf-8")


def _md_lines(findings: Sequence[Finding]) -> list[str]:
    counts = summarize(findings)
    lines = [
        "# ANUBIS - Relatorio de findings",
        "",
        f"Total: {len(findings)} finding(s).",
        "",
        "## Resumo por severidade",
        "",
        "| Severidade | Qtd |",
        "| --- | --- |",
    ]
    for sev in reversed(list(Severity)):  # critical primeiro
        lines.append(f"| {sev.value} | {counts[sev.value]} |")
    lines.append("")
    lines.append("## Findings")
    if not findings:
        lines += ["", "Nenhum finding provado."]
        return lines
    for i, f in enumerate(findings, start=1):
        cvss = "n/d" if f.cvss is None else f"{f.cvss}"
        lines += [
            "",
            f"### {i}. {f.title}",
            "",
            f"- id: {f.id}",
            f"- severidade: {f.severity.value}",
            f"- cvss: {cvss}",
            f"- owasp: {f.owasp or 'n/d'}",
            f"- status: {f.status.value}",
            f"- evidencia: {', '.join(f.evidence_ids) or 'n/d'}",
        ]
        if f.description:
            lines += ["", f.description]
        for artifact in f.evidence_artifacts:
            lines.append(f"- arquivo: {artifact.name} (SHA-256: {artifact.sha256})")
        for review in f.reviews:
            lines += ["", f"Revisão manual ({review.verdict.value}):", review.note]
        if f.poc:
            lines += ["", "PoC:", f.poc]
    return lines
