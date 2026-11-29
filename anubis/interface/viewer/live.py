"""Acompanha snapshots do grafo no terminal, em modo somente leitura."""

from __future__ import annotations

from pathlib import Path
from time import sleep

from rich.console import Console
from rich.live import Live
from rich.table import Table
from rich.text import Text

from anubis.graph.store import DualGraph, GraphStore


def render_agents(graph: DualGraph) -> Table:
    table = Table(title=Text(f"Run {graph.run_id} · {len(graph.findings)} finding(s)"))
    for name in ("Agente", "Papel", "Tarefa", "Estado", "Atualizado (UTC)"):
        table.add_column(name)
    tarefas = sorted(graph.tarefas.values(), key=lambda tarefa: tarefa.updated_at, reverse=True)
    for tarefa in tarefas:
        table.add_row(
            Text(tarefa.agent or "—"),
            Text(tarefa.role),
            Text(tarefa.id),
            Text(tarefa.status.value),
            Text(tarefa.updated_at.isoformat()),
        )
    if not tarefas:
        table.caption = "Nenhuma tarefa registrada neste snapshot."
    return table


def follow_run(path: Path, console: Console) -> None:
    """Mostra os estados à medida que o produtor salva o grafo."""
    if path.is_dir() or path.suffix.lower() != ".json":
        path = path / "graph.json"
    if not console.is_terminal:
        console.print(render_agents(GraphStore.load(path).graph))
        return

    last_payload: str | None = None
    with Live(console=console, auto_refresh=False) as display:
        while True:
            try:
                payload = path.read_text(encoding="utf-8")
                if payload != last_payload:
                    graph = DualGraph.model_validate_json(payload)
                    display.update(render_agents(graph), refresh=True)
                    last_payload = payload
            except FileNotFoundError:
                display.update(Text(f"Aguardando {path}"), refresh=True)
                last_payload = None
            except ValueError:
                display.update(
                    Text(f"Snapshot inválido em {path}. Aguardando atualização."),
                    refresh=True,
                )
                last_payload = None
            sleep(1)
