"""Relatório HTML local, com dados escapados e sem dependências externas."""

from __future__ import annotations

from collections.abc import Sequence
from html import escape

from anubis.graph.models import Finding


def render_html(findings: Sequence[Finding]) -> bytes:
    sections = "".join(_finding_section(finding) for finding in findings)
    if not sections:
        sections = "<p>Nenhum finding registrado.</p>"
    document = f"""<!doctype html>
<html lang="pt-BR">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Relatório de findings · 4NUB15</title>
<style>
  :root {{ color-scheme: light dark; font-family: system-ui, sans-serif; }}
  body {{ margin: 3rem auto; padding: 0 1.25rem; max-width: 65ch; line-height: 1.55; }}
  details {{ border-top: 1px solid GrayText; padding: 1rem 0; overflow-wrap: anywhere; }}
  summary {{ cursor: pointer; font-weight: 650; }}
  .description {{ white-space: pre-wrap; }}
</style>
<main>
<h1>Relatório de findings · 4NUB15</h1>
<p>Total de findings: {len(findings)}</p>
{sections}
</main>
</html>
"""
    return document.encode("utf-8")


def _finding_section(finding: Finding) -> str:
    artifacts = "".join(
        f"<li>{escape(item.name)} ({item.size_bytes} bytes)"
        f"<br>SHA-256 <code>{escape(item.sha256)}</code></li>"
        for item in finding.evidence_artifacts
    )
    evidence = f"<h3>Arquivos de evidência</h3><ul>{artifacts}</ul>" if artifacts else ""
    reference_ids = ", ".join(finding.evidence_ids)
    if reference_ids:
        evidence += f"<p>IDs de evidência: {escape(reference_ids)}</p>"
    reviews = "".join(
        f"<li>{escape(review.verdict.value)} · {escape(review.recorded_at.isoformat())}"
        f'<p class="description">{escape(review.note)}</p></li>'
        for review in finding.reviews
    )
    history = f"<h3>Revisões manuais</h3><ol>{reviews}</ol>" if reviews else ""
    return (
        f"<details><summary>{escape(finding.title)} · {escape(finding.severity.value)}</summary>"
        f"<p>ID: {escape(finding.id)} · Verificação: {escape(finding.status.value)}</p>"
        f'<p class="description">{escape(finding.description)}</p>{evidence}{history}</details>'
    )
