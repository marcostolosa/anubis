"""Entrypoint da CLI do ANUBIS (`anubis ...`).

Skeleton: os comandos existem e validam argumentos, mas a execução real é
delegada ao `anubis.core.runner`, ainda não implementado (ver INSTRUCTIONS fase 1).
"""

from __future__ import annotations

from pathlib import Path

import typer
from rich.console import Console

from anubis import __version__

app = typer.Typer(
    name="anubis",
    help="ANUBIS - offensive security agents (uso autorizado apenas).",
    no_args_is_help=True,
    add_completion=False,
)
console = Console()


def _version_callback(value: bool) -> None:
    if value:
        console.print(f"ANUBIS {__version__}")
        raise typer.Exit()


@app.callback()
def _root(
    _version: bool = typer.Option(
        False, "--version", "-V", callback=_version_callback, is_eager=True,
        help="Mostra a versão e sai.",
    ),
) -> None:
    """Orquestrador de agentes de offensive security."""


@app.command()
def scan(
    target: str = typer.Option(
        ..., "--target", "-t", help="Alvo: dir, repo, URL, IP, OpenAPI/Postman."
    ),
    scope: Path = typer.Option(
        None, "--scope", help="Arquivo de escopo/RoE (YAML). Obrigatório fora de lab."
    ),
    scan_mode: str = typer.Option("balanced", "--scan-mode", help="quick | balanced | deep."),
    non_interactive: bool = typer.Option(
        False, "-n", "--non-interactive", help="Headless; exit!=0 se achar vuln."
    ),
    multi: bool = typer.Option(
        False, "--multi", help="Ligar o Graph of Agents (planner + workers em paralelo)."
    ),
    diff: bool = typer.Option(
        False, "--diff", help="CI: recorta o escopo aos arquivos alterados (git diff)."
    ),
    diff_base: str = typer.Option(
        "HEAD~1", "--diff-base", help="Base do diff para --diff (ref git)."
    ),
) -> None:
    """Roda uma varredura contra um alvo autorizado."""
    from anubis.config.settings import load_settings
    from anubis.core.runner import (
        EXIT_FINDINGS,
        EXIT_REFUSED,
        ScanRequest,
        execute_scan,
        git_changed_files,
    )

    console.print(f"[yellow]\\[!] uso autorizado apenas[/] - alvo: [bold]{target}[/]")
    settings = load_settings()
    if multi:
        settings = settings.model_copy(update={"multi_agent": True})

    changed_files: list[str] | None = None
    if diff:
        changed_files = git_changed_files(diff_base)
        if changed_files:
            console.print(
                f"[cyan]\\[diff][/] escopo recortado a {len(changed_files)} arquivo(s) alterado(s)."
            )
        else:
            console.print("[yellow]\\[diff][/] nenhum arquivo alterado detectado (sem recorte).")

    result = execute_scan(
        ScanRequest(
            target=target,
            scope_file=scope,
            scan_mode=scan_mode,
            non_interactive=non_interactive,
            changed_files=changed_files,
        ),
        settings=settings,
    )

    if result.exit_code == EXIT_REFUSED:
        console.print(f"[red]scan recusado[/] - {result.refused_reason}")
        raise typer.Exit(code=result.exit_code)

    n = len(result.findings)
    if n:
        console.print(f"[bold red]{n} finding(s)[/] em {result.turns} turno(s):")
        for f in result.findings:
            console.print(f"  - \\[{f.severity.value}] {f.title} (id={f.id})")
    else:
        console.print(f"[green]sem findings[/] em {result.turns} turno(s).")

    if result.exit_code == EXIT_FINDINGS:
        console.print("[yellow]exit!=0[/] (modo -n: findings presentes).")
    raise typer.Exit(code=result.exit_code)


@app.command()
def view(run: str = typer.Argument(None, help="Nome do run a visualizar.")) -> None:
    """Abre o viewer local (mapa de agentes + findings)."""
    # TODO(fase 5): servir anubis.interface.viewer em 127.0.0.1 com token.
    raise typer.Exit(code=_not_implemented("view"))


@app.command()
def skills() -> None:
    """Lista as skills disponíveis."""
    from anubis.skills.loader import list_skills

    found = list_skills()
    if not found:
        console.print("[yellow]nenhuma skill encontrada[/] em anubis/skills/.")
        return
    console.print(f"[bold]{len(found)} skill(s) disponível(is):[/]")
    for skill in found:
        console.print(f"  - [cyan]{skill.name}[/]: {skill.description}")


@app.command()
def report(
    run: Path = typer.Option(
        ..., "--run", "-r", help="graph.json do run (ou diretório do run)."
    ),
    fmt: str = typer.Option("md", "--format", "-f", help="sarif | md | json | csv | pdf."),
    out: Path = typer.Option(
        None, "--out", "-o", help="Arquivo de saída (padrão: stdout para texto)."
    ),
) -> None:
    """Exporta os findings de um run no formato pedido."""
    from anubis.graph.store import GraphStore
    from anubis.report.engine import EXPORT_FORMATS, export

    if fmt not in EXPORT_FORMATS:
        console.print(f"[red]formato inválido[/]: {fmt} (use um de {', '.join(EXPORT_FORMATS)})")
        raise typer.Exit(code=2)

    graph_path = run / "graph.json" if run.is_dir() else run
    if not graph_path.exists():
        console.print(f"[red]run não encontrado[/]: {graph_path}")
        raise typer.Exit(code=2)

    store = GraphStore.load(graph_path)
    findings = list(store.graph.findings.values())
    data = export(findings, fmt)

    if out is not None:
        out.write_bytes(data)
        console.print(f"[green]relatório escrito[/]: {out} ({len(findings)} finding(s), {fmt}).")
        return
    if fmt == "pdf":
        console.print("[yellow]pdf é binário[/]: use --out para gravar em arquivo.")
        raise typer.Exit(code=2)
    console.print(data.decode("utf-8"))


@app.command()
def ingest(
    scanner: str = typer.Option(..., "--scanner", "-s", help="nuclei | bbot."),
    file: Path = typer.Option(..., "--file", "-f", help="Saída JSON do scanner."),
    run: Path = typer.Option(
        ..., "--run", "-r", help="graph.json do run (criado se não existir)."
    ),
) -> None:
    """Importa a saída de um scanner externo para o dual-graph de um run."""
    import secrets
    from datetime import UTC, datetime

    from anubis.enrich.ingest import SCANNERS
    from anubis.enrich.ingest import ingest as run_ingest
    from anubis.graph.store import GraphStore

    if scanner.strip().lower() not in SCANNERS:
        console.print(f"[red]scanner inválido[/]: {scanner} (use {' | '.join(SCANNERS)}).")
        raise typer.Exit(code=2)
    if not file.exists():
        console.print(f"[red]arquivo não encontrado[/]: {file}")
        raise typer.Exit(code=2)

    graph_path = run / "graph.json" if run.is_dir() else run
    if graph_path.exists():
        store = GraphStore.load(graph_path)
    else:
        from anubis.graph.store import DualGraph

        run_id = f"ingest-{datetime.now(UTC).strftime('%Y%m%d-%H%M%S')}-{secrets.token_hex(3)}"
        store = GraphStore(path=graph_path, graph=DualGraph(run_id=run_id))

    text = file.read_text(encoding="utf-8")
    result = run_ingest(scanner, text, store)
    store.save()
    console.print(f"[green]{result.summary()}[/] -> {graph_path}")


def _not_implemented(cmd: str) -> int:
    console.print(f"[red]`anubis {cmd}` ainda não implementado[/] (ver INSTRUCTIONS.md).")
    return 2


def main() -> None:
    """Console-script entrypoint (pyproject [project.scripts])."""
    app()


if __name__ == "__main__":
    main()
