"""Ingest de scanners externos para o dual-graph (fase 6).

Importa a saida JSON de scanners de terceiros e a projeta no
:class:`~anubis.graph.store.GraphStore`:

- **nuclei** (``-jsonl``/``-json``): cada resultado vira um :class:`Finding`
  (severidade, OWASP/CWE e CVSS quando houver) mais os assets (host/endpoint).
- **BBOT** (eventos NDJSON): cada evento vira asset(s) e aresta(s) no asset graph
  (ex.: host -resolves_to-> ip, host -has_service-> porta, host -has_endpoint->
  url); eventos de vulnerabilidade/finding tambem viram :class:`Finding`.

Ambos os formatos aceitam JSON array, um objeto unico ou NDJSON (um objeto por
linha), que e o default de ambas as ferramentas.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from anubis.graph.models import (
    Asset,
    AssetKind,
    Finding,
    Severity,
    VerificationStatus,
)
from anubis.graph.store import GraphStore

#: Scanners suportados pelo comando ``anubis ingest``.
SCANNERS = ("nuclei", "bbot")

_VALID_SEVERITIES = {s.value for s in Severity}


@dataclass
class IngestResult:
    """Resumo do que foi importado para o grafo."""

    scanner: str
    findings: int = 0
    assets: int = 0
    edges: int = 0
    skipped: int = 0
    finding_ids: list[str] = field(default_factory=list)

    def summary(self) -> str:
        return (
            f"[ingest:{self.scanner}] {self.findings} finding(s), {self.assets} asset(s), "
            f"{self.edges} aresta(s), {self.skipped} ignorado(s)."
        )


def load_records(text: str) -> list[dict[str, Any]]:
    """Normaliza a saida de um scanner em uma lista de objetos JSON.

    Aceita (nessa ordem): array JSON, objeto unico, ou NDJSON (um objeto por
    linha, formato default de nuclei ``-jsonl`` e BBOT). Linhas vazias/invalidas
    sao ignoradas no modo NDJSON.
    """
    text = text.strip()
    if not text:
        return []
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        return _load_ndjson(text)
    if isinstance(parsed, list):
        return [item for item in parsed if isinstance(item, dict)]
    if isinstance(parsed, dict):
        return [parsed]
    return []


def _load_ndjson(text: str) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            records.append(obj)
    return records


def ingest(scanner: str, text: str, store: GraphStore) -> IngestResult:
    """Despacha o ingest conforme ``scanner`` (``nuclei`` | ``bbot``)."""
    key = scanner.strip().lower()
    records = load_records(text)
    if key == "nuclei":
        return ingest_nuclei(records, store)
    if key == "bbot":
        return ingest_bbot(records, store)
    raise ValueError(f"scanner desconhecido: {scanner!r} (use {' | '.join(SCANNERS)})")


# ---------------------------------------------------------------------------
# nuclei
# ---------------------------------------------------------------------------
def ingest_nuclei(records: Iterable[dict[str, Any]], store: GraphStore) -> IngestResult:
    """Projeta resultados do nuclei em findings + assets no grafo."""
    result = IngestResult(scanner="nuclei")
    for raw in records:
        if not isinstance(raw, dict):
            result.skipped += 1
            continue
        info_raw = raw.get("info")
        info: dict[str, Any] = info_raw if isinstance(info_raw, dict) else {}
        location = _nuclei_location(raw)
        if location:
            asset = _add_location_asset(store, location)
            if asset is not None:
                result.assets += 1
        finding = _nuclei_finding(raw, info, location)
        store.add_finding(finding)
        result.findings += 1
        result.finding_ids.append(finding.id)
    return result


def _nuclei_location(raw: dict[str, Any]) -> str:
    """Melhor localizador do resultado: matched-at, depois host, depois url."""
    for key in ("matched-at", "matched_at", "host", "url"):
        value = raw.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return ""


def _nuclei_finding(raw: dict[str, Any], info: dict[str, Any], location: str) -> Finding:
    template = str(raw.get("template-id") or raw.get("templateID") or raw.get("template") or "")
    name = str(info.get("name") or template or "finding nuclei")
    severity = _severity(str(info.get("severity", "info")))
    owasp = _nuclei_owasp(info)
    cvss = _nuclei_cvss(info)
    description = str(info.get("description", "")).strip()
    finding_id = f"nuclei-{template or uuid.uuid4().hex[:8]}-{uuid.uuid4().hex[:4]}"
    poc = _nuclei_poc(raw, location)
    return Finding(
        id=finding_id,
        title=name,
        severity=severity,
        cvss=cvss,
        owasp=owasp,
        description=description,
        poc=poc,
        status=VerificationStatus.UNVERIFIED,
    )


def _nuclei_poc(raw: dict[str, Any], location: str) -> str:
    parts: list[str] = []
    if location:
        parts.append(f"matched-at: {location}")
    matcher = raw.get("matcher-name") or raw.get("matcher_name")
    if isinstance(matcher, str) and matcher:
        parts.append(f"matcher: {matcher}")
    extracted = raw.get("extracted-results") or raw.get("extracted_results")
    if isinstance(extracted, list) and extracted:
        parts.append("extracted: " + ", ".join(str(x) for x in extracted))
    return "\n".join(parts)


def _nuclei_owasp(info: dict[str, Any]) -> str | None:
    classification = info.get("classification")
    if isinstance(classification, dict):
        for key in ("owasp", "owasp-id", "owasp_id"):
            value = classification.get(key)
            if isinstance(value, str) and value.strip():
                return value.strip()
            if isinstance(value, list) and value:
                return str(value[0])
    tags = info.get("tags")
    tag_list = tags if isinstance(tags, list) else str(tags or "").split(",")
    for tag in tag_list:
        text = str(tag).strip().lower()
        if text.startswith("owasp"):
            return str(tag).strip()
    return None


def _nuclei_cvss(info: dict[str, Any]) -> float | None:
    classification = info.get("classification")
    if isinstance(classification, dict):
        for key in ("cvss-score", "cvss_score", "cvss-metrics-score"):
            value = classification.get(key)
            if isinstance(value, int | float):
                return float(value)
            if isinstance(value, str) and value.strip():
                try:
                    return float(value)
                except ValueError:
                    continue
    return None


# ---------------------------------------------------------------------------
# BBOT
# ---------------------------------------------------------------------------
#: Mapeia o ``type`` de evento BBOT para o tipo de asset do ANUBIS.
_BBOT_ASSET_KINDS: dict[str, AssetKind] = {
    "DNS_NAME": AssetKind.HOST,
    "DNS_NAME_UNRESOLVED": AssetKind.HOST,
    "IP_ADDRESS": AssetKind.HOST,
    "OPEN_TCP_PORT": AssetKind.SERVICE,
    "PROTOCOL": AssetKind.SERVICE,
    "URL": AssetKind.ENDPOINT,
    "URL_UNVERIFIED": AssetKind.ENDPOINT,
    "HTTP_RESPONSE": AssetKind.ENDPOINT,
    "STORAGE_BUCKET": AssetKind.SERVICE,
    "EMAIL_ADDRESS": AssetKind.CREDENTIAL,
}

#: Relacao da aresta host -> asset por tipo.
_BBOT_RELATIONS: dict[AssetKind, str] = {
    AssetKind.HOST: "resolves_to",
    AssetKind.SERVICE: "has_service",
    AssetKind.ENDPOINT: "has_endpoint",
    AssetKind.CREDENTIAL: "has_credential",
}

#: Tipos de evento BBOT que representam vulnerabilidade/finding.
_BBOT_FINDING_TYPES = frozenset({"VULNERABILITY", "FINDING"})


def ingest_bbot(records: Iterable[dict[str, Any]], store: GraphStore) -> IngestResult:
    """Projeta eventos do BBOT em assets/arestas (e findings de VULNERABILITY)."""
    result = IngestResult(scanner="bbot")
    for raw in records:
        if not isinstance(raw, dict):
            result.skipped += 1
            continue
        event_type = str(raw.get("type", "")).strip()
        if event_type in _BBOT_FINDING_TYPES:
            _ingest_bbot_finding(raw, event_type, store, result)
            continue
        kind = _BBOT_ASSET_KINDS.get(event_type)
        if kind is None:
            result.skipped += 1
            continue
        _ingest_bbot_asset(raw, kind, store, result)
    return result


def _event_value(raw: dict[str, Any]) -> str:
    """Valor textual de um evento BBOT (``data`` e string ou objeto)."""
    data = raw.get("data")
    if isinstance(data, str):
        return data.strip()
    if isinstance(data, dict):
        for key in ("url", "host", "name", "description"):
            value = data.get(key)
            if isinstance(value, str) and value.strip():
                return value.strip()
    return str(raw.get("host", "")).strip()


def _ingest_bbot_asset(
    raw: dict[str, Any], kind: AssetKind, store: GraphStore, result: IngestResult
) -> None:
    value = _event_value(raw)
    if not value:
        result.skipped += 1
        return
    child = store.add_asset(kind, value, attributes={"source": "bbot"})
    result.assets += 1

    parent_host = str(raw.get("host", "")).strip()
    if parent_host and parent_host != value:
        parent = store.add_asset(AssetKind.HOST, parent_host, attributes={"source": "bbot"})
        result.assets += 1
        relation = _BBOT_RELATIONS.get(kind, "related")
        store.add_edge(parent.id, child.id, relation)
        result.edges += 1


def _ingest_bbot_finding(
    raw: dict[str, Any], event_type: str, store: GraphStore, result: IngestResult
) -> None:
    data = raw.get("data")
    description = ""
    severity_text = "info" if event_type == "FINDING" else "medium"
    host = str(raw.get("host", "")).strip()
    if isinstance(data, dict):
        description = str(data.get("description", "")).strip()
        severity_text = str(data.get("severity", severity_text))
        host = str(data.get("host", host)).strip() or host
    elif isinstance(data, str):
        description = data.strip()

    if host:
        store.add_asset(AssetKind.HOST, host, attributes={"source": "bbot"})
        result.assets += 1

    finding = Finding(
        id=f"bbot-{event_type.lower()}-{uuid.uuid4().hex[:8]}",
        title=description[:120] or f"{event_type} (bbot)",
        severity=_severity(severity_text),
        description=description,
        poc=f"host: {host}" if host else "",
        status=VerificationStatus.UNVERIFIED,
    )
    store.add_finding(finding)
    result.findings += 1
    result.finding_ids.append(finding.id)


# ---------------------------------------------------------------------------
# comuns
# ---------------------------------------------------------------------------
def _severity(value: str) -> Severity:
    text = str(value).strip().lower()
    return Severity(text) if text in _VALID_SEVERITIES else Severity.INFO


def _add_location_asset(store: GraphStore, location: str) -> Asset | None:
    """Cria um asset endpoint/host a partir de um localizador (url ou host)."""
    kind = AssetKind.ENDPOINT if "://" in location else AssetKind.HOST
    return store.add_asset(kind, location, attributes={"source": "nuclei"})
