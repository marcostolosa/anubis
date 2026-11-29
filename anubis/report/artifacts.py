"""Leitura e armazenamento local de resultados para relatórios."""

from __future__ import annotations

import json
import shutil
from collections.abc import Iterable
from hashlib import sha256
from pathlib import Path
from tempfile import mkdtemp

from pydantic import TypeAdapter

from anubis.graph.models import EvidenceArtifact, Finding, FindingReview, ReviewVerdict
from anubis.graph.store import DualGraph
from anubis.report.engine import REPORT_SCHEMA, export

_FINDINGS = TypeAdapter(list[Finding])


def save_findings(findings: Iterable[Finding], runs_dir: Path) -> Path:
    """Grava um relatório em um diretório privado e exclusivo do run."""
    data = export(findings, "json")
    reports = runs_dir / "reports"
    reports.mkdir(parents=True, exist_ok=True)
    directory = Path(mkdtemp(prefix="run-", dir=reports))
    path = directory / "findings.json"
    pending = directory / ".findings.json.tmp"
    try:
        pending.write_bytes(data)
        pending.replace(path)
    except OSError:
        shutil.rmtree(directory, ignore_errors=True)
        raise
    return path


def load_findings(source: Path) -> list[Finding]:
    """Lê um grafo salvo ou o JSON nativo de relatórios, inclusive sem versão."""
    if source.is_dir():
        graph = source / "graph.json"
        source = graph if graph.is_file() else source / "findings.json"
    if not source.is_file():
        raise FileNotFoundError(f"run ou relatório não encontrado: {source}")

    text = source.read_text(encoding="utf-8")
    payload = json.loads(text)
    if not isinstance(payload, dict):
        raise ValueError("esperado um grafo de run ou relatório JSON do 4NUB15")
    if "run_id" in payload:
        return list(DualGraph.model_validate(payload).findings.values())
    if payload.get("tool") != "ANUBIS" or payload.get("schema", REPORT_SCHEMA) != REPORT_SCHEMA:
        raise ValueError("formato de relatório JSON não reconhecido")
    return _FINDINGS.validate_python(payload.get("findings"))


def select_finding(findings: Iterable[Finding], finding_id: str) -> Finding:
    matches = [finding for finding in findings if finding.id == finding_id]
    if len(matches) != 1:
        raise ValueError(f"esperado um único finding com ID {finding_id!r}")
    return matches[0]


def record_review(finding: Finding, verdict: ReviewVerdict, note: str) -> None:
    """Anexa uma decisão manual ao histórico, sem inferir seu resultado."""
    finding.reviews.append(FindingReview(verdict=verdict, note=note.strip()))


def attach_evidence(findings: list[Finding], finding_id: str, path: Path) -> None:
    """Registra a impressão digital de uma evidência fornecida pelo operador."""
    finding = select_finding(findings, finding_id)
    if not path.is_file():
        raise ValueError(f"arquivo de evidência não encontrado: {path}")
    digest = sha256()
    size = 0
    with path.open("rb") as source:
        while chunk := source.read(1024 * 1024):
            digest.update(chunk)
            size += len(chunk)

    fingerprint = digest.hexdigest()
    if all(item.sha256 != fingerprint for item in finding.evidence_artifacts):
        finding.evidence_artifacts.append(
            EvidenceArtifact(name=path.name, sha256=fingerprint, size_bytes=size)
        )
