"""Memoria de runs anteriores: achar o ultimo teste do MESMO alvo.

Cada run persiste o dual-graph em ``runs_dir/<run_id>/graph.json`` (com o
``target`` e os ``findings`` dentro). Para dar memoria ao agente num reteste, a
CLI procura aqui o graph do ultimo run do mesmo alvo e injeta os findings no
contexto (``prior_context``), alem de comparar o resultado novo com ele
(``report.diff``). Puro: so le disco, sem rede nem sandbox.
"""

from __future__ import annotations

from pathlib import Path

from anubis.graph.models import Finding
from anubis.graph.store import DualGraph


def _load_graph(graph_json: Path) -> DualGraph | None:
    try:
        return DualGraph.model_validate_json(graph_json.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None  # arquivo sumiu/corrompido/escrita parcial: ignora


def last_run_graph_for_target(
    runs_dir: Path | str, target: str, *, exclude_run_id: str | None = None
) -> DualGraph | None:
    """Graph do run mais recente (por mtime) cujo ``target`` casa; ``None`` se nenhum.

    ``exclude_run_id`` pula o run atual (seu graph.json pode ja existir e vazio).
    """
    base = Path(runs_dir)
    if not base.is_dir():
        return None
    best: tuple[float, DualGraph] | None = None
    for graph_json in base.glob("*/graph.json"):
        if exclude_run_id is not None and graph_json.parent.name == exclude_run_id:
            continue
        graph = _load_graph(graph_json)
        if graph is None or graph.target != target:
            continue
        try:
            mtime = graph_json.stat().st_mtime
        except OSError:
            continue
        if best is None or mtime > best[0]:
            best = (mtime, graph)
    return best[1] if best is not None else None


def findings_of(graph: DualGraph) -> list[Finding]:
    """Findings do graph como lista (a ordem do dict e a de insercao)."""
    return list(graph.findings.values())


def render_prior_context(findings: list[Finding], *, when: str = "") -> str:
    """Resumo dos findings do teste anterior para injetar no ``prior_context``.

    E o texto que o motor embrulha em CONTEXTO DO TESTE ANTERIOR; mantem curto
    (titulo + severidade + status), que e o que o agente precisa para reverificar.
    """
    rotulo = f"Teste anterior ({when})" if when else "Teste anterior"
    if not findings:
        return f"{rotulo}: nenhum finding provado."
    linhas = [f"{rotulo}, {len(findings)} finding(s):"]
    for f in findings[:20]:
        linhas.append(f"- [{f.severity.value}] {f.title} (status: {f.status.value})")
    return "\n".join(linhas)
