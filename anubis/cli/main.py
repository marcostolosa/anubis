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
    help="ANUBIS — offensive security agents (uso autorizado apenas).",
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
    target: str = typer.Option(..., "--target", "-t", help="Alvo: dir, repo, URL, IP, OpenAPI/Postman."),
    scope: Path = typer.Option(None, "--scope", help="Arquivo de escopo/RoE (YAML). Obrigatório fora de lab."),
    scan_mode: str = typer.Option("balanced", "--scan-mode", help="quick | balanced | deep."),
    non_interactive: bool = typer.Option(False, "-n", "--non-interactive", help="Headless; exit!=0 se achar vuln."),
) -> None:
    """Roda uma varredura contra um alvo autorizado."""
    console.print(f"[yellow]⚠ uso autorizado apenas[/] — alvo: [bold]{target}[/] · modo: {scan_mode}")
    # TODO(fase 1): from anubis.core.runner import run_scan; run_scan(...)
    # TODO(fase 4): recusar o alvo se `scope`/RoE ausente ou fora de escopo (anubis.guard).
    raise typer.Exit(code=_not_implemented("scan"))


@app.command()
def view(run: str = typer.Argument(None, help="Nome do run a visualizar.")) -> None:
    """Abre o viewer local (mapa de agentes + findings)."""
    # TODO(fase 5): servir anubis.interface.viewer em 127.0.0.1 com token.
    raise typer.Exit(code=_not_implemented("view"))


@app.command()
def skills() -> None:
    """Lista as skills disponíveis."""
    # TODO(fase 3): from anubis.skills.loader import list_skills
    raise typer.Exit(code=_not_implemented("skills"))


def _not_implemented(cmd: str) -> int:
    console.print(f"[red]`anubis {cmd}` ainda não implementado[/] — skeleton (ver INSTRUCTIONS.md).")
    return 2


def main() -> None:
    """Console-script entrypoint (pyproject [project.scripts])."""
    app()


if __name__ == "__main__":
    main()
