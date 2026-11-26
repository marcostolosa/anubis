"""Projecao do dual-graph para o hero 3D (Graph of Agents) do portal.

Converte o estado de um run (``anubis.graph.store.DualGraph``) em nos e arestas
simples que o frontend renderiza em three.js: o orchestrator no centro, os
agentes especializados (intents) em orbita e os findings provados pendurados nos
agentes que os acharam. Quando ainda nao ha ``graph.json`` (scan recem-disparado
ou modo single-agent), sintetiza a topologia base a partir do status do scan.
"""

from __future__ import annotations

from pathlib import Path

from pydantic import BaseModel, Field

from anubis.graph.models import IntentStatus
from anubis.graph.store import DualGraph, GraphStore
from anubis.portal.models import ScanRun, ScanStatus

_NodeStatus = str  # "pending" | "running" | "done" | "failed"

_INTENT_STATUS: dict[IntentStatus, _NodeStatus] = {
    IntentStatus.PENDING: "pending",
    IntentStatus.DISPATCHED: "running",
    IntentStatus.IN_PROGRESS: "running",
    IntentStatus.DONE: "done",
    IntentStatus.FAILED: "failed",
    IntentStatus.SKIPPED: "failed",
}

_ORCHESTRATOR = "orchestrator"
_BASE_ROLES = ("recon", "exploit", "post_exploit")


class GraphNode(BaseModel):
    id: str
    label: str
    kind: str  # orchestrator | agent | target | finding
    status: _NodeStatus = "pending"
    role: str | None = None
    severity: str | None = None


class GraphEdge(BaseModel):
    source: str
    target: str
    relation: str = "coordinates"


class GraphView(BaseModel):
    run_id: str = ""
    target: str = ""
    nodes: list[GraphNode] = Field(default_factory=list)
    edges: list[GraphEdge] = Field(default_factory=list)
    coverage: dict[str, int] = Field(
        default_factory=lambda: {"covered": 0, "pending": 0, "total": 0}
    )
    live: bool = False


def _short(text: str, limit: int = 60) -> str:
    text = text.strip().replace("\n", " ")
    return text if len(text) <= limit else text[: limit - 1] + "…"


def from_dualgraph(graph: DualGraph) -> GraphView:
    """Projeta um ``DualGraph`` real no grafo do hero."""
    nodes: list[GraphNode] = [
        GraphNode(id=_ORCHESTRATOR, label="Orchestrator", kind="orchestrator", status="running")
    ]
    edges: list[GraphEdge] = []

    if graph.target:
        nodes.append(
            GraphNode(id="target", label=_short(graph.target), kind="target", status="done")
        )
        edges.append(GraphEdge(source=_ORCHESTRATOR, target="target", relation="targets"))

    any_running = False
    for intent in graph.intents.values():
        status = _INTENT_STATUS.get(intent.status, "pending")
        any_running = any_running or status == "running"
        nodes.append(
            GraphNode(
                id=intent.id,
                label=_short(intent.objective or intent.role),
                kind="agent",
                status=status,
                role=intent.role,
            )
        )
        edges.append(GraphEdge(source=_ORCHESTRATOR, target=intent.id))

    # Findings ligam-se ao agente que os provou (via attempts), senao ao orchestrator.
    finding_parent: dict[str, str] = {}
    for attempt in graph.attempts:
        if attempt.intent_id:
            for fid in attempt.finding_ids:
                finding_parent[fid] = attempt.intent_id

    for finding in graph.findings.values():
        nodes.append(
            GraphNode(
                id=finding.id,
                label=_short(finding.title),
                kind="finding",
                status="done",
                severity=finding.severity.value,
            )
        )
        parent = finding_parent.get(finding.id, _ORCHESTRATOR)
        if parent not in {n.id for n in nodes}:
            parent = _ORCHESTRATOR
        edges.append(GraphEdge(source=parent, target=finding.id, relation="proves"))

    nodes[0].status = "running" if any_running else "done"
    covered = sum(1 for e in graph.coverage.values() if e.covered)
    total = len(graph.coverage)
    return GraphView(
        run_id=graph.run_id,
        target=graph.target,
        nodes=nodes,
        edges=edges,
        coverage={"covered": covered, "pending": total - covered, "total": total},
        live=True,
    )


def _status_for(scan_status: ScanStatus) -> tuple[_NodeStatus, _NodeStatus]:
    """(status do orchestrator, status dos workers) sintetizado do scan."""
    if scan_status is ScanStatus.RUNNING:
        return "running", "running"
    if scan_status is ScanStatus.COMPLETED:
        return "done", "done"
    if scan_status in {ScanStatus.FAILED, ScanStatus.REFUSED}:
        return "failed", "failed"
    return "pending", "pending"


def synthesize(scan: ScanRun) -> GraphView:
    """Topologia base quando ainda nao ha dual-graph: orchestrator + alvo + workers."""
    orch_status, worker_status = _status_for(scan.status)
    nodes = [
        GraphNode(id=_ORCHESTRATOR, label="Orchestrator", kind="orchestrator", status=orch_status),
        GraphNode(id="target", label=_short(scan.target), kind="target", status="done"),
    ]
    edges = [GraphEdge(source=_ORCHESTRATOR, target="target", relation="targets")]
    for role in _BASE_ROLES:
        nodes.append(
            GraphNode(id=f"agent_{role}", label=role, kind="agent", status=worker_status, role=role)
        )
        edges.append(GraphEdge(source=_ORCHESTRATOR, target=f"agent_{role}"))
    return GraphView(run_id=scan.id, target=scan.target, nodes=nodes, edges=edges, live=False)


def view_for_scan(scan: ScanRun) -> GraphView:
    """Grafo do hero: usa ``graph.json`` real sob ``run_dir`` se existir; senao sintetiza."""
    if scan.run_dir:
        path = _newest_graph(Path(scan.run_dir))
        if path is not None:
            try:
                return from_dualgraph(GraphStore.load(path).graph)
            except (OSError, ValueError):
                pass
    return synthesize(scan)


def _newest_graph(run_dir: Path) -> Path | None:
    """Acha o ``graph.json`` mais recente sob ``run_dir`` (o motor cria subpastas por run)."""
    if not run_dir.exists():
        return None
    candidates = sorted(
        run_dir.rglob("graph.json"), key=lambda p: p.stat().st_mtime, reverse=True
    )
    return candidates[0] if candidates else None
