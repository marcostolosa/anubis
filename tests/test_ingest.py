"""Testes do ingest de scanners externos (nuclei/BBOT) para o dual-graph."""

from __future__ import annotations

import json
from pathlib import Path

from anubis.enrich.ingest import ingest, ingest_bbot, ingest_nuclei, load_records
from anubis.graph.models import AssetKind, Severity
from anubis.graph.store import DualGraph, GraphStore

_NUCLEI_JSONL = "\n".join(
    [
        json.dumps(
            {
                "template-id": "CVE-2021-44228",
                "info": {
                    "name": "Apache Log4j RCE",
                    "severity": "critical",
                    "tags": ["cve", "owasp-a06"],
                    "classification": {"cvss-score": 10.0, "owasp": "A06:2021"},
                    "description": "Log4Shell",
                },
                "host": "https://alvo.local",
                "matched-at": "https://alvo.local/api",
                "matcher-name": "word",
            }
        ),
        json.dumps(
            {
                "template-id": "tech-detect",
                "info": {"name": "Nginx detectado", "severity": "info"},
                "host": "alvo.local",
            }
        ),
    ]
)

_BBOT_NDJSON = "\n".join(
    [
        json.dumps({"type": "DNS_NAME", "data": "www.alvo.local", "host": "alvo.local"}),
        json.dumps(
            {"type": "OPEN_TCP_PORT", "data": "alvo.local:443", "host": "alvo.local"}
        ),
        json.dumps({"type": "URL", "data": "https://alvo.local/login", "host": "alvo.local"}),
        json.dumps(
            {
                "type": "VULNERABILITY",
                "data": {
                    "description": "SQLi em /login",
                    "severity": "high",
                    "host": "alvo.local",
                },
                "host": "alvo.local",
            }
        ),
        json.dumps({"type": "SOMETHING_UNKNOWN", "data": "x", "host": "alvo.local"}),
    ]
)


def _store(tmp_path: Path) -> GraphStore:
    return GraphStore(path=tmp_path / "graph.json", graph=DualGraph(run_id="t"))


def test_load_records_array_e_ndjson() -> None:
    assert load_records('[{"a":1},{"b":2}]') == [{"a": 1}, {"b": 2}]
    assert load_records('{"a":1}') == [{"a": 1}]
    assert load_records('{"a":1}\n{"b":2}\n') == [{"a": 1}, {"b": 2}]
    assert load_records("") == []
    assert load_records("lixo\n{bad") == []


def test_ingest_nuclei_cria_findings_e_assets(tmp_path: Path) -> None:
    store = _store(tmp_path)
    result = ingest_nuclei(load_records(_NUCLEI_JSONL), store)

    assert result.findings == 2
    assert result.assets == 2
    findings = list(store.graph.findings.values())
    log4j = next(f for f in findings if "Log4j" in f.title)
    assert log4j.severity == Severity.CRITICAL
    assert log4j.owasp == "A06:2021"
    assert log4j.cvss == 10.0
    assert "alvo.local/api" in log4j.poc

    # Asset de endpoint foi criado a partir do matched-at.
    endpoints = [a for a in store.graph.assets.values() if a.kind == AssetKind.ENDPOINT]
    assert any("alvo.local/api" in a.value for a in endpoints)


def test_ingest_bbot_cria_assets_arestas_e_finding(tmp_path: Path) -> None:
    store = _store(tmp_path)
    result = ingest_bbot(load_records(_BBOT_NDJSON), store)

    kinds = {a.kind for a in store.graph.assets.values()}
    assert AssetKind.HOST in kinds
    assert AssetKind.SERVICE in kinds
    assert AssetKind.ENDPOINT in kinds
    # Arestas host -> (service/endpoint/dns) criadas.
    assert result.edges >= 3
    relations = {e.relation for e in store.graph.edges}
    assert {"has_service", "has_endpoint", "resolves_to"} <= relations
    # VULNERABILITY virou finding; tipo desconhecido foi ignorado.
    assert result.findings == 1
    assert result.skipped == 1
    vuln = next(iter(store.graph.findings.values()))
    assert vuln.severity == Severity.HIGH


def test_ingest_dispatch_e_persiste(tmp_path: Path) -> None:
    store = _store(tmp_path)
    result = ingest("nuclei", _NUCLEI_JSONL, store)
    assert result.scanner == "nuclei" and result.findings == 2
    assert "finding" in result.summary()


def test_ingest_scanner_invalido(tmp_path: Path) -> None:
    store = _store(tmp_path)
    try:
        ingest("zap", "[]", store)
    except ValueError as exc:
        assert "desconhecido" in str(exc)
    else:  # pragma: no cover - deve levantar
        raise AssertionError("esperava ValueError")


def test_ingest_nuclei_deduplica_reimportacao(tmp_path: Path) -> None:
    store = _store(tmp_path)
    first = ingest("nuclei", _NUCLEI_JSONL, store)
    second = ingest("nuclei", _NUCLEI_JSONL, store)
    assert first.findings == 2
    assert second.findings == 0
    assert second.skipped == 2
    assert len(store.graph.findings) == 2


def test_ingest_semgrep(tmp_path: Path) -> None:
    payload = json.dumps(
        {
            "results": [
                {
                    "check_id": "python.lang.security.audit.exec-used",
                    "path": "app.py",
                    "start": {"line": 7},
                    "extra": {
                        "message": "Uso perigoso de exec",
                        "severity": "ERROR",
                        "lines": "exec(user_input)",
                        "metadata": {"owasp": ["A03:2021"]},
                    },
                }
            ]
        }
    )
    store = _store(tmp_path)
    result = ingest("semgrep", payload, store)
    finding = next(iter(store.graph.findings.values()))
    assert result.findings == 1
    assert finding.severity == Severity.HIGH
    assert finding.affected_components == ["app.py:7"]
    assert finding.owasp == "A03:2021"


def test_ingest_sarif(tmp_path: Path) -> None:
    payload = json.dumps(
        {
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {"driver": {"name": "CodeQL"}},
                    "results": [
                        {
                            "ruleId": "js/sql-injection",
                            "level": "error",
                            "message": {"text": "SQL injection"},
                            "locations": [
                                {
                                    "physicalLocation": {
                                        "artifactLocation": {"uri": "src/db.js"},
                                        "region": {"startLine": 42},
                                    }
                                }
                            ],
                        }
                    ],
                }
            ],
        }
    )
    store = _store(tmp_path)
    result = ingest("sarif", payload, store)
    finding = next(iter(store.graph.findings.values()))
    assert result.findings == 1
    assert finding.severity == Severity.HIGH
    assert finding.affected_components == ["src/db.js:42"]
    assert "CodeQL" in finding.summary
