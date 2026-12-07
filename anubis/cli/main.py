"""Entrypoint da CLI do ANUBIS (`anubis ...`)."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING, Literal

import typer
from rich.console import Console

from anubis import __version__
from anubis.graph.models import ReviewVerdict

if TYPE_CHECKING:
    from anubis.graph.models import Finding

app = typer.Typer(
    name="anubis",
    help="ANUBIS - offensive security agents (uso autorizado apenas).",
    no_args_is_help=True,
    add_completion=False,
)
console = Console()
error_console = Console(stderr=True)
auth_app = typer.Typer(help="Conecta e verifica contas de assinatura dos CLIs oficiais.")
app.add_typer(auth_app, name="auth")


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
def up(
    open_browser: bool = typer.Option(
        True, "--open/--no-open", help="Abrir o navegador no Portal ao final."
    ),
    build: bool = typer.Option(
        False, "--build", help="Rebuilda a imagem do Portal antes de subir."
    ),
    port: int = typer.Option(8000, "--port", help="Porta do Portal (host)."),
) -> None:
    """Sobe a stack (Postgres + Portal) com docker compose e abre o navegador.

    Um comando so: `anubis up`. Rode no diretorio do projeto (onde esta o
    docker-compose.yml). A imagem do sandbox e buildada a parte: `docker compose
    build sandbox`.
    """
    import shutil
    import subprocess  # nosec B404
    import time
    import urllib.error
    import urllib.request
    import webbrowser

    if not Path("docker-compose.yml").is_file():
        error_console.print(
            "docker-compose.yml nao encontrado - rode `anubis up` na raiz do projeto.",
            markup=False,
        )
        raise typer.Exit(code=2)
    if shutil.which("docker") is None:
        error_console.print("docker nao encontrado no PATH - instale/abra o Docker.", markup=False)
        raise typer.Exit(code=2)

    cmd = ["docker", "compose", "up", "-d"]
    if build:
        cmd.append("--build")
    console.print("[cyan]\\[up][/] subindo Postgres + Portal...")
    try:
        subprocess.run(cmd, check=True)  # noqa: S603  # nosec B603
    except subprocess.CalledProcessError as exc:
        error_console.print(f"docker compose up falhou (exit {exc.returncode}).", markup=False)
        raise typer.Exit(code=1) from exc

    url = f"http://localhost:{port}"
    console.print(f"[cyan]\\[up][/] aguardando o Portal em {url} ...")
    ready = False
    for _ in range(60):
        try:
            with urllib.request.urlopen(url, timeout=2):  # noqa: S310 - localhost fixo
                ready = True
                break
        except (urllib.error.URLError, OSError):
            time.sleep(2)
    if ready:
        console.print(f"[green]\\[up][/] Portal no ar: [bold]{url}[/]")
    else:
        console.print(
            f"[yellow]\\[up][/] Portal ainda nao respondeu; veja os logs: "
            f"docker compose logs -f portal. URL: {url}"
        )
    if open_browser and ready:
        webbrowser.open(url)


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
    llm: Literal["api", "codex", "claude"] | None = typer.Option(
        None,
        "--llm",
        help="Backend: api (LiteLLM), codex (assinatura ChatGPT) ou claude (assinatura Claude).",
    ),
    diff: bool = typer.Option(
        False, "--diff", help="CI: recorta o escopo aos arquivos alterados (git diff)."
    ),
    diff_base: str = typer.Option(
        "HEAD~1", "--diff-base", help="Base do diff para --diff (ref git)."
    ),
    mcp: bool = typer.Option(
        False,
        "--mcp",
        help="Ativa servidores MCP explicitamente permitidos na configuração.",
    ),
    resume: str = typer.Option(
        None, "--resume", help="Retoma um run anterior pelo run_id (nao refaz o ja feito)."
    ),
) -> None:
    """Roda uma varredura contra um alvo autorizado."""
    from anubis.config.settings import load_settings
    from anubis.core.runner import (
        EXIT_ERROR,
        EXIT_FINDINGS,
        EXIT_REFUSED,
        ScanRequest,
        execute_scan,
        git_changed_files,
    )
    from anubis.report.artifacts import save_findings

    console.print(f"[yellow]\\[!] uso autorizado apenas[/] - alvo: [bold]{target}[/]")
    settings = load_settings()
    if llm is not None:
        settings = settings.model_copy(
            update={"llm": settings.llm.model_copy(update={"backend": llm})}
        )
    if multi:
        settings = settings.model_copy(update={"multi_agent": True})

    changed_files: list[str] | None = None
    if diff:
        try:
            changed_files = git_changed_files(diff_base)
        except (RuntimeError, ValueError) as exc:
            error_console.print(f"não foi possível calcular o diff: {exc}", markup=False)
            raise typer.Exit(code=EXIT_ERROR) from exc
        if changed_files:
            console.print(
                f"[cyan]\\[diff][/] escopo recortado a {len(changed_files)} arquivo(s) alterado(s)."
            )
        else:
            console.print("[yellow]\\[diff][/] nenhum arquivo alterado detectado (sem recorte).")

    # Whitebox: se o alvo for um diretorio local, trata como codigo-fonte (SAST).
    source_dir: Path | None = None
    target_path = Path(target)
    if target_path.is_dir():
        source_dir = target_path.resolve()
        console.print(f"[cyan]\\[whitebox][/] codigo-fonte local: [bold]{source_dir}[/]")

    # Memoria do ultimo teste: num reteste do MESMO alvo (sem --resume), carrega os
    # findings do run anterior no contexto do agente e, ao final, mostra o diff
    # (corrigidos / ainda abertos / novos). Sem run anterior, nao muda nada.
    from anubis.report.history import (
        findings_of,
        last_run_graph_for_target,
        render_prior_context,
    )

    prior_context = ""
    previous_findings: list[Finding] = []
    if not resume:
        prev_graph = last_run_graph_for_target(settings.runs_dir, target)
        if prev_graph is not None:
            previous_findings = findings_of(prev_graph)
            prior_context = render_prior_context(previous_findings)
            console.print(
                f"[cyan]\\[memoria][/] alvo ja testado antes: "
                f"{len(previous_findings)} finding(s) do ultimo run carregado(s) no contexto."
            )

    result = execute_scan(
        ScanRequest(
            target=target,
            scope_file=scope,
            scan_mode=scan_mode,
            non_interactive=non_interactive,
            changed_files=changed_files,
            use_mcp=mcp,
            source_dir=source_dir,
            resume_run_id=resume,
            prior_context=prior_context,
        ),
        settings=settings,
    )

    if result.exit_code == EXIT_REFUSED:
        console.print(f"[red]scan recusado[/] - {result.refused_reason}")
        raise typer.Exit(code=result.exit_code)
    if result.exit_code == EXIT_ERROR:
        reason = result.refused_reason or "erro no motor"
        error_console.print(f"erro no scan: {reason}", markup=False)
        raise typer.Exit(code=result.exit_code)

    try:
        saved = save_findings(result.findings, settings.runs_dir)
    except (OSError, ValueError) as exc:
        error_console.print(f"não foi possível salvar os findings: {exc}", markup=False)
        raise typer.Exit(code=EXIT_ERROR) from exc
    console.print(f"findings salvos em {saved}", markup=False)

    n = len(result.findings)
    if n:
        console.print(f"[bold red]{n} finding(s)[/] em {result.turns} turno(s):")
        for f in result.findings:
            console.print(f"  - \\[{f.severity.value}] {f.title} (id={f.id})")
    else:
        console.print(f"[green]sem findings[/] em {result.turns} turno(s).")

    # Diff com o ultimo teste do mesmo alvo (so quando havia run anterior).
    if previous_findings:
        from anubis.report.diff import diff_findings, render_diff

        console.print("")
        console.print(render_diff(diff_findings(previous_findings, result.findings)), markup=False)

    if result.exit_code == EXIT_FINDINGS:
        console.print("[yellow]exit!=0[/] (modo -n: findings presentes).")
    raise typer.Exit(code=result.exit_code)


@auth_app.command("login")
def auth_login(
    provider: Literal["codex", "claude"] = typer.Argument(
        ..., help="Conta a conectar: codex ou claude."
    ),
) -> None:
    """Abre o fluxo oficial de login; o ANUBIS nunca recebe a credencial."""
    from anubis.llm.subscription import SubscriptionCLIError, login

    try:
        exit_code = login(provider)
    except SubscriptionCLIError as exc:
        error_console.print(str(exc), markup=False)
        raise typer.Exit(code=2) from exc
    if exit_code != 0:
        raise typer.Exit(code=exit_code)
    console.print(f"[green]{provider} conectado[/]. Use `anubis scan --llm {provider} ...`.")


@auth_app.command("status")
def auth_status_command() -> None:
    """Mostra disponibilidade e login sem imprimir dados pessoais ou tokens."""
    from rich.table import Table

    from anubis.llm.subscription import auth_status

    table = Table(title="Contas LLM")
    for column in ("Backend", "CLI", "Login", "Plano"):
        table.add_column(column)
    for provider in ("codex", "claude"):
        status = auth_status(provider)
        table.add_row(
            provider,
            "instalado" if status["installed"] else "ausente",
            "conectado" if status["logged_in"] else "desconectado",
            str(status.get("plan") or "—"),
        )
    console.print(table)


@app.command()
def doctor() -> None:
    """Valida configuração e dependências locais sem iniciar um scan."""
    from rich.table import Table

    from anubis.config.settings import load_settings
    from anubis.diagnostics import CheckStatus, doctor_ready, run_doctor

    checks = run_doctor(load_settings())
    table = Table(title="ANUBIS preflight")
    for column in ("Check", "Status", "Detalhe"):
        table.add_column(column)
    colors = {
        CheckStatus.OK: "green",
        CheckStatus.WARN: "yellow",
        CheckStatus.FAIL: "red",
    }
    for check in checks:
        color = colors[check.status]
        table.add_row(check.name, f"[{color}]{check.status.value}[/]", check.detail)
    console.print(table)
    if not doctor_ready(checks):
        raise typer.Exit(code=2)


@app.command()
def view(
    run: Path = typer.Argument(..., help="Diretório do run ou arquivo JSON."),
    html: Path | None = typer.Option(None, "--html", help="Grava uma página HTML local."),
    live: bool = typer.Option(False, "--live", help="Acompanha o graph.json no terminal."),
) -> None:
    """Mostra os findings de um run salvo no terminal."""
    from rich.table import Table
    from rich.text import Text

    from anubis.report.engine import export, sort_findings

    if live:
        from anubis.interface.viewer.live import follow_run

        if html is not None:
            raise typer.BadParameter("--live e --html são modos distintos.")
        try:
            follow_run(run, console)
        except KeyboardInterrupt:
            return
        except (OSError, ValueError) as exc:
            error_console.print(f"não foi possível ler o grafo: {exc}", markup=False)
            raise typer.Exit(code=2) from exc
        return

    findings = sort_findings(_read_report_findings(run))
    if html is not None:
        try:
            with html.open("xb") as output:
                output.write(export(findings, "html"))
        except OSError as exc:
            error_console.print(f"não foi possível gravar o HTML: {exc}", markup=False)
            raise typer.Exit(code=2) from exc
        console.print(f"Relatório HTML salvo em {html}", markup=False)
        return
    if not findings:
        console.print("Nenhum finding registrado.")
        return
    table = Table(title=f"Findings ({len(findings)})")
    for column in ("ID", "Severidade", "Título", "Verificação", "Evidências"):
        table.add_column(column)
    for finding in findings:
        table.add_row(
            Text(finding.id),
            finding.severity.value,
            Text(finding.title),
            finding.status.value,
            Text(
                ", ".join(finding.evidence_ids + [item.name for item in finding.evidence_artifacts])
                or "—"
            ),
        )
    console.print(table)


@app.command()
def evidence(
    run: Path = typer.Option(..., "--run", "-r", help="Diretório do run ou arquivo JSON."),
    finding_id: str = typer.Option(..., "--finding", help="ID do finding."),
    file: Path = typer.Option(..., "--file", help="Arquivo local de evidência."),
) -> None:
    """Vincula um arquivo já coletado e salva uma nova cópia do relatório."""
    from anubis.config.settings import load_settings
    from anubis.report.artifacts import attach_evidence, save_findings

    findings = _read_report_findings(run)
    try:
        attach_evidence(findings, finding_id, file)
        saved = save_findings(findings, load_settings().runs_dir)
    except (OSError, ValueError) as exc:
        error_console.print(f"não foi possível registrar a evidência: {exc}", markup=False)
        raise typer.Exit(code=2) from exc
    console.print(f"Relatório com evidência salvo em {saved}", markup=False)


@app.command()
def review(
    run: Path = typer.Option(..., "--run", "-r", help="Diretório do run ou arquivo JSON."),
    finding_id: str = typer.Option(..., "--finding", help="ID do finding."),
    verdict: ReviewVerdict = typer.Option(..., "--verdict", help="Resultado da revisão manual."),
    note: str = typer.Option(..., "--note", help="Justificativa da decisão."),
) -> None:
    """Registra uma revisão manual em uma nova cópia do relatório."""
    from anubis.config.settings import load_settings
    from anubis.report.artifacts import record_review, save_findings, select_finding

    findings = _read_report_findings(run)
    try:
        record_review(select_finding(findings, finding_id), verdict, note)
        saved = save_findings(findings, load_settings().runs_dir)
    except (OSError, ValueError) as exc:
        error_console.print(f"não foi possível registrar a revisão: {exc}", markup=False)
        raise typer.Exit(code=2) from exc
    console.print(f"Relatório com revisão salvo em {saved}", markup=False)


@app.command()
def review_prompt(
    run: Path = typer.Option(..., "--run", "-r", help="Diretório do run ou arquivo JSON."),
) -> None:
    """Prepara texto para revisar findings em uma sessão do Claude Code ou Codex."""
    from anubis.report.review_prompt import build_review_prompt

    typer.echo(build_review_prompt(_read_report_findings(run)), nl=False)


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
        ..., "--run", "-r", help="Diretório do run, graph.json ou relatório JSON."
    ),
    fmt: str = typer.Option(
        "md", "--format", "-f", help="sarif | md | json | csv | pdf | sysreptor | html."
    ),
    out: Path = typer.Option(
        None, "--out", "-o", help="Arquivo de saída (padrão: stdout para texto)."
    ),
) -> None:
    """Exporta os findings de um run no formato pedido."""
    from anubis.report.engine import EXPORT_FORMATS, export

    if fmt not in EXPORT_FORMATS:
        formats = ", ".join(EXPORT_FORMATS)
        error_console.print(f"formato inválido: {fmt} (use um de {formats})", markup=False)
        raise typer.Exit(code=2)

    if fmt == "pdf" and out is None:
        console.print("[yellow]pdf é binário[/]: use --out para gravar em arquivo.")
        raise typer.Exit(code=2)
    findings = _read_report_findings(run)
    try:
        data = export(findings, fmt)
        if out is not None:
            out.write_bytes(data)
    except (OSError, ValueError) as exc:
        error_console.print(f"não foi possível exportar o relatório: {exc}", markup=False)
        raise typer.Exit(code=2) from exc
    if out is not None:
        console.print(
            f"relatório escrito: {out} ({len(findings)} finding(s), {fmt}).",
            markup=False,
        )
        return
    typer.echo(data.decode("utf-8"))


def _read_report_findings(run: Path) -> list[Finding]:
    from anubis.report.artifacts import load_findings

    try:
        return load_findings(run)
    except (OSError, ValueError) as exc:
        error_console.print(str(exc), markup=False)
        raise typer.Exit(code=2) from exc


@app.command()
def ingest(
    scanner: str = typer.Option(
        ..., "--scanner", "-s", help="nuclei | bbot | semgrep | sarif."
    ),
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
    try:
        size = file.stat().st_size
    except OSError as exc:
        error_console.print(f"não foi possível inspecionar o arquivo: {exc}", markup=False)
        raise typer.Exit(code=2) from exc
    max_size = 50 * 1024 * 1024
    if size > max_size:
        error_console.print("arquivo de ingest excede o limite de 50 MiB", markup=False)
        raise typer.Exit(code=2)

    graph_path = run / "graph.json" if run.is_dir() else run
    if graph_path.exists():
        store = GraphStore.load(graph_path)
    else:
        from anubis.graph.store import DualGraph

        run_id = f"ingest-{datetime.now(UTC).strftime('%Y%m%d-%H%M%S')}-{secrets.token_hex(3)}"
        store = GraphStore(path=graph_path, graph=DualGraph(run_id=run_id))

    try:
        text = file.read_text(encoding="utf-8")
        result = run_ingest(scanner, text, store)
    except (OSError, UnicodeError, ValueError) as exc:
        error_console.print(f"falha na ingestão: {exc}", markup=False)
        raise typer.Exit(code=2) from exc
    store.save()
    console.print(f"[green]{result.summary()}[/] -> {graph_path}")


def main() -> None:
    """Console-script entrypoint (pyproject [project.scripts])."""
    app()


if __name__ == "__main__":
    main()
