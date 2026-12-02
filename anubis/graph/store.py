"""Camada (5) - persistencia do dual-graph + coverage ledger.

Mantem, por run, o estado que os agentes compartilham:

- ``asset_graph``: nos :class:`~anubis.graph.models.Asset` + arestas
  :class:`~anubis.graph.models.AssetEdge` (o que existe).
- ``exploration_graph``: :class:`~anubis.graph.models.Tarefa` +
  :class:`~anubis.graph.models.Attempt` (o que foi tentado e por que).
- ``coverage``: ledger de :class:`~anubis.graph.models.CoverageEntry`.
- ``findings``: findings provados, ligados a assets/tentativas.

Persistido em ``settings.runs_dir/<run>/graph.json`` (JSON via pydantic). O backend
Postgres fica para depois, atras do extra ``[db]``. O store e thread-safe (os
agentes do Graph of Agents rodam em paralelo e escrevem aqui).
"""

from __future__ import annotations

import os
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path

from pydantic import BaseModel, Field

from anubis.graph.models import (
    Asset,
    AssetEdge,
    AssetKind,
    Attempt,
    AttemptOutcome,
    CoverageEntry,
    Finding,
    Tarefa,
    TarefaStatus,
    _now,
)


def _replace_with_retry(src: Path, dst: Path, attempts: int = 5) -> None:
    """``os.replace`` com retry curto (C-007).

    No Windows, renomear por cima de um arquivo aberto por um leitor (o portal lendo
    ``graph.json`` enquanto o motor salva) pode levantar ``PermissionError``. Em vez de
    perder a persistencia, tenta de novo algumas vezes com um backoff curto.
    """
    for i in range(attempts):
        try:
            os.replace(src, dst)
            return
        except PermissionError:
            if i == attempts - 1:
                raise
            time.sleep(0.05 * (i + 1))


def _rid(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:8]}"


class DualGraph(BaseModel):
    """Estado serializavel de um run (asset + exploration + coverage + findings)."""

    run_id: str
    goal: str = ""
    target: str = ""
    assets: dict[str, Asset] = Field(default_factory=dict)
    edges: list[AssetEdge] = Field(default_factory=list)
    tarefas: dict[str, Tarefa] = Field(default_factory=dict)
    attempts: list[Attempt] = Field(default_factory=list)
    coverage: dict[str, CoverageEntry] = Field(default_factory=dict)
    findings: dict[str, Finding] = Field(default_factory=dict)


@dataclass
class GraphStore:
    """Fachada thread-safe sobre :class:`DualGraph` com persistencia em disco."""

    path: Path
    graph: DualGraph
    _lock: threading.RLock = field(default_factory=threading.RLock, init=False, repr=False)

    # -- ciclo de vida -----------------------------------------------------
    @classmethod
    def create(
        cls, runs_dir: Path, run_id: str, *, goal: str = "", target: str = ""
    ) -> GraphStore:
        """Cria um store vazio para ``run_id`` em ``runs_dir/<run_id>/graph.json``."""
        path = Path(runs_dir) / run_id / "graph.json"
        graph = DualGraph(run_id=run_id, goal=goal, target=target)
        return cls(path=path, graph=graph)

    @classmethod
    def load(cls, path: Path) -> GraphStore:
        """Carrega um store persistido de ``path``."""
        path = Path(path)
        graph = DualGraph.model_validate_json(path.read_text(encoding="utf-8"))
        return cls(path=path, graph=graph)

    def save(self) -> Path:
        """Escreve o estado atual em ``self.path`` (JSON) e devolve o caminho.

        Escrita atomica: grava num temporario no mesmo diretorio e faz ``os.replace``
        (rename atomico), para nao corromper ``graph.json`` se o processo cair no meio.
        """
        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            payload = self.graph.model_dump_json(indent=2)
            tmp = self.path.with_name(f"{self.path.name}.{uuid.uuid4().hex[:8]}.tmp")
            tmp.write_text(payload, encoding="utf-8")
            _replace_with_retry(tmp, self.path)
            return self.path

    # -- asset graph -------------------------------------------------------
    def add_asset(
        self,
        kind: AssetKind | str,
        value: str,
        *,
        asset_id: str | None = None,
        attributes: dict[str, str] | None = None,
        in_scope: bool = True,
    ) -> Asset:
        """Adiciona (ou reaproveita) um asset. Dedupe por (kind, value)."""
        kind_enum = AssetKind(kind) if not isinstance(kind, AssetKind) else kind
        with self._lock:
            existing = self._find_asset(kind_enum, value)
            if existing is not None:
                if attributes:
                    existing.attributes.update(attributes)
                return existing
            asset = Asset(
                id=asset_id or _rid("a"),
                kind=kind_enum,
                value=value,
                attributes=dict(attributes or {}),
                in_scope=in_scope,
            )
            self.graph.assets[asset.id] = asset
            return asset

    def add_edge(
        self,
        source: str,
        target: str,
        relation: str = "related",
        *,
        attributes: dict[str, str] | None = None,
    ) -> AssetEdge:
        """Liga dois assets por ``relation`` (dedupe por source/target/relation)."""
        with self._lock:
            for edge in self.graph.edges:
                if edge.source == source and edge.target == target and edge.relation == relation:
                    return edge
            edge = AssetEdge(
                source=source, target=target, relation=relation, attributes=dict(attributes or {})
            )
            self.graph.edges.append(edge)
            return edge

    def _find_asset(self, kind: AssetKind, value: str) -> Asset | None:
        for asset in self.graph.assets.values():
            if asset.kind is kind and asset.value == value:
                return asset
        return None

    # -- exploration graph -------------------------------------------------
    def add_tarefa(
        self,
        role: str,
        objective: str,
        *,
        target: str = "",
        tarefa_id: str | None = None,
        depth: int = 0,
    ) -> Tarefa:
        """Registra uma tarefa (planejada pelo orchestrator)."""
        with self._lock:
            tarefa = Tarefa(
                id=tarefa_id or _rid("i"),
                role=role,
                objective=objective,
                target=target,
                depth=depth,
            )
            self.graph.tarefas[tarefa.id] = tarefa
            return tarefa

    def update_tarefa(
        self,
        tarefa_id: str,
        *,
        status: TarefaStatus | None = None,
        agent: str | None = None,
    ) -> Tarefa | None:
        """Atualiza status/agente de uma tarefa; devolve ``None`` se nao existir."""
        with self._lock:
            tarefa = self.graph.tarefas.get(tarefa_id)
            if tarefa is None:
                return None
            if status is not None:
                tarefa.status = status
            if agent is not None:
                tarefa.agent = agent
            tarefa.updated_at = _now()
            return tarefa

    def record_attempt(
        self,
        agent: str,
        *,
        tarefa_id: str | None = None,
        summary: str = "",
        outcome: AttemptOutcome | str = AttemptOutcome.INCONCLUSIVE,
        asset_ids: list[str] | None = None,
        finding_ids: list[str] | None = None,
    ) -> Attempt:
        """Grava o resultado de uma tentativa no exploration graph."""
        outcome_enum = (
            outcome if isinstance(outcome, AttemptOutcome) else _parse_outcome(outcome)
        )
        with self._lock:
            attempt = Attempt(
                id=_rid("t"),
                tarefa_id=tarefa_id,
                agent=agent,
                summary=summary,
                outcome=outcome_enum,
                asset_ids=list(asset_ids or []),
                finding_ids=list(finding_ids or []),
            )
            self.graph.attempts.append(attempt)
            return attempt

    def add_finding(self, finding: Finding) -> Finding:
        """Insere/atualiza um finding no grafo (dedupe por id)."""
        with self._lock:
            self.graph.findings[finding.id] = finding
            return finding

    # -- coverage ----------------------------------------------------------
    def mark_coverage(
        self,
        key: str,
        *,
        category: str = "",
        target: str = "",
        covered: bool = True,
        note: str = "",
    ) -> CoverageEntry:
        """Marca uma entrada do coverage ledger como coberta/pendente."""
        with self._lock:
            entry = self.graph.coverage.get(key)
            if entry is None:
                entry = CoverageEntry(
                    key=key, category=category, target=target, covered=covered, note=note
                )
                self.graph.coverage[key] = entry
            else:
                entry.covered = covered
                if category:
                    entry.category = category
                if target:
                    entry.target = target
                if note:
                    entry.note = note
                entry.updated_at = _now()
            return entry

    def coverage_summary(self) -> dict[str, int]:
        """Totais do ledger: ``covered``, ``pending`` e ``total``."""
        with self._lock:
            total = len(self.graph.coverage)
            covered = sum(1 for e in self.graph.coverage.values() if e.covered)
            return {"covered": covered, "pending": total - covered, "total": total}

    # -- leitura -----------------------------------------------------------
    def snapshot(self) -> DualGraph:
        """Copia imutavel do estado (para serializar/inspecionar sem corrida)."""
        with self._lock:
            return self.graph.model_copy(deep=True)

    def view(self) -> str:
        """Resumo textual do estado para o agente (view do grafo)."""
        with self._lock:
            g = self.graph
            cov = self.coverage_summary()
            lines = [
                f"run={g.run_id} target={g.target}",
                f"assets={len(g.assets)} edges={len(g.edges)} "
                f"tarefas={len(g.tarefas)} attempts={len(g.attempts)} "
                f"findings={len(g.findings)}",
                f"coverage: {cov['covered']}/{cov['total']} coberto "
                f"({cov['pending']} pendente)",
            ]
            for tarefa in g.tarefas.values():
                lines.append(
                    f"  tarefa {tarefa.id} [{tarefa.role}] {tarefa.status.value}: "
                    f"{tarefa.objective}"
                )
            for finding in g.findings.values():
                lines.append(
                    f"  finding {finding.id} [{finding.severity.value}] {finding.title}"
                )
            return "\n".join(lines)


def _parse_outcome(value: str) -> AttemptOutcome:
    text = str(value).strip().lower()
    try:
        return AttemptOutcome(text)
    except ValueError:
        return AttemptOutcome.INCONCLUSIVE
