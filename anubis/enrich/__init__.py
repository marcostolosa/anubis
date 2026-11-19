"""ANUBIS :: enrich - ingest de scanners externos para o dual-graph (fase 6)."""

from __future__ import annotations

from anubis.enrich.ingest import (
    SCANNERS,
    IngestResult,
    ingest,
    ingest_bbot,
    ingest_nuclei,
    load_records,
)

__all__ = [
    "SCANNERS",
    "IngestResult",
    "ingest",
    "ingest_bbot",
    "ingest_nuclei",
    "load_records",
]
