"""Tools de evidencia (camada 4/5): captura de PoC e visao do trafego.

- ``screenshot``: tira um print REAL do PoC dentro do sandbox e copia a imagem para o
  diretorio de evidencia do run no host (e opcionalmente vincula ao finding). Prova
  visual que vai pro report. Dois caminhos:
  * PoC WEB: fotografa a pagina no Chrome headless (agent-browser) - estado atual ou
    reaberta via ``url``.
  * PoC NAO-WEB (RDP/SSH/SMB/banco/flag): passe ``command`` (roda no sandbox e renderiza
    stdout/stderr como print de terminal) ou ``text`` (renderiza a saida que voce ja tem).
    Isso evita a tela BRANCA de tentar fotografar um acesso nao-web num navegador vazio.
- ``proxy_flows``: devolve as ultimas requisicoes HTTP/HTTPS capturadas pelo proxy
  de evidencia, para o agente/LLM acompanhar o trafego gerado nos testes.
"""

from __future__ import annotations

import html as _html
import re
import shlex
import time

from anubis.guard.target_gate import check_command
from anubis.tools.base import tool
from anubis.tools.context import current_context

_SAFE = re.compile(r"[^A-Za-z0-9._-]")

#: Abaixo disto um PNG de pagina inteira e quase certamente uma tela BRANCA (navegador
#: em about:blank) - nao gravamos prova inutil; pedimos ao agente a captura certa.
_MIN_PNG_BYTES = 3000


def _terminal_html(title: str, meta: str, body: str) -> str:
    """HTML tipo terminal (fundo escuro, monospace) para virar print de PoC NAO-WEB.

    Renderizado pelo mesmo agent-browser, garante uma imagem legivel e nao-branca
    provando acesso RDP/SSH/shell/flag, no mesmo padrao visual do report.
    """
    return (
        "<!doctype html><html><head><meta charset='utf-8'><style>"
        "html,body{margin:0;background:#0b0f17;}"
        ".wrap{padding:22px 26px;font:14px/1.55 'DejaVu Sans Mono',Menlo,Consolas,monospace;"
        "color:#d7dce5;}"
        ".hdr{color:#7cf3a0;font-weight:bold;border-bottom:1px solid #1e2636;"
        "padding-bottom:10px;margin-bottom:12px;}"
        ".meta{color:#6b7484;font-size:12px;margin-bottom:14px;white-space:pre-wrap;"
        "word-break:break-word;}"
        "pre{white-space:pre-wrap;word-break:break-word;margin:0;}"
        "</style></head><body><div class='wrap'>"
        f"<div class='hdr'>PROVA: {_html.escape(title)}</div>"
        f"<div class='meta'>{_html.escape(meta)}</div>"
        f"<pre>{_html.escape(body)}</pre>"
        "</div></body></html>"
    )


def _probe_png_size(ctx: object, remote: str) -> int:
    probe = ctx.sandbox.exec(  # type: ignore[attr-defined]
        f"stat -c %s {shlex.quote(remote)} 2>/dev/null || echo 0", timeout=15
    )
    try:
        return int((probe.output or "0").strip().split()[0])
    except (ValueError, IndexError):
        return 0


def _capture_terminal(ctx: object, title: str, proof_text: str, remote: str) -> bool:
    """Grava ``proof_text`` (comando + saida REAL ja capturada) como PRINT.

    Tenta primeiro uma JANELA DE TERMINAL REAL: abre um ``xterm`` num display Xvfb
    mostrando a saida e fotografa a janela com ``scrot`` (e o que o usuario pede - um
    terminal de verdade). Se o sandbox ainda nao tem xterm/scrot, cai para o render
    HTML estilo-terminal pelo agent-browser. Em AMBOS os casos a saida vem da execucao
    real (``proof_text``), nunca de texto que o agente inventou. Devolve True se gravou.
    """
    safe = _SAFE.sub("_", title).strip("_") or "poc"
    txt_remote = f"/work/evidence/{safe}.term.txt"
    try:
        ctx.sandbox.copy_in(proof_text.encode("utf-8"), txt_remote)  # type: ignore[attr-defined]
    except Exception:  # noqa: BLE001 - copia best-effort
        return False

    # 1) Terminal REAL (xterm numa tela Xvfb) -> print da janela.
    xterm_cmd = (
        "export DISPLAY=:99; "
        "if ! pgrep -x Xvfb >/dev/null 2>&1; then "
        "(Xvfb :99 -screen 0 1600x1000x24 >/dev/null 2>&1 &); sleep 1.5; fi; "
        "if command -v xterm >/dev/null 2>&1 && command -v scrot >/dev/null 2>&1; then "
        "xterm -geometry 190x50 -bg black -fg '#d7dce5' "
        "-fa 'DejaVu Sans Mono' -fs 11 -hold -e bash -lc "
        f"{shlex.quote(f'cat {shlex.quote(txt_remote)}')} >/dev/null 2>&1 & "
        "XP=$!; sleep 2; scrot -o " + shlex.quote(remote) + " >/dev/null 2>&1; RC=$?; "
        "kill $XP >/dev/null 2>&1; exit $RC; "
        "else exit 7; fi"
    )
    res = ctx.sandbox.exec(xterm_cmd, timeout=40)  # type: ignore[attr-defined]
    if res.exit_code == 0 and _probe_png_size(ctx, remote) >= _MIN_PNG_BYTES:
        return True

    # 2) Fallback: render HTML estilo-terminal (mesma saida real) pelo agent-browser.
    src = f"/work/evidence/{safe}.src.html"
    head, _, rest = proof_text.partition("\n")
    try:
        ctx.sandbox.copy_in(  # type: ignore[attr-defined]
            _terminal_html(title, head, rest.strip("\n")).encode("utf-8"), src
        )
    except Exception:  # noqa: BLE001
        return False
    nav = (
        f"agent-browser open file://{src} "
        "&& (agent-browser wait --load load 2>/dev/null || true) "
        "&& agent-browser wait 400 >/dev/null 2>&1 && "
    )
    cmd = f"mkdir -p /work/evidence && {nav}agent-browser screenshot --full {shlex.quote(remote)}"
    out = ctx.sandbox.exec(cmd, timeout=120)  # type: ignore[attr-defined]
    return out.exit_code == 0 and _probe_png_size(ctx, remote) > 0


def _persist(ctx: object, safe: str, remote: str, finding_id: str) -> str:
    """Copia o print para a pasta de evidencia do host, vincula ao finding e nota."""
    saved = remote
    if ctx.evidence_dir is not None:  # type: ignore[attr-defined]
        try:
            dest = ctx.evidence_dir / f"{safe}.png"  # type: ignore[attr-defined]
            ctx.sandbox.copy_out(remote, dest)  # type: ignore[attr-defined]
            saved = str(dest)
        except Exception as exc:  # noqa: BLE001 - copia best-effort
            saved = f"{remote} (nao copiado p/ host: {type(exc).__name__})"
    if finding_id and ctx.recorder is not None:  # type: ignore[attr-defined]
        ctx.recorder.bind(finding_id, f"screenshot:{safe}.png")  # type: ignore[attr-defined]
    ctx.add_note(  # type: ignore[attr-defined]
        f"screenshot PoC -> {saved}" + (f" [finding {finding_id}]" if finding_id else "")
    )
    return f"[screenshot] evidencia capturada: {saved}"


@tool(
    "screenshot",
    "Captura um screenshot REAL com SINAL de seguranca para o relatorio/operador. Vale "
    "quando mostra: (a) a vuln em si ou o que a prova - XSS disparado no navegador, ponto de "
    "injecao + shell aberta com id/hostname/whoami de um RCE, dado exposto, token roubado; ou "
    "(b) uma descoberta de seguranca util - directory listing exposto, painel admin/login "
    "interessante, erro revelador (stacktrace/caminho/versao), banner/tecnologia que abre "
    "superficie. NAO gaste print com tela sem sinal nenhum (homepage comum e vazia, pagina em "
    "branco, 'progresso'): isso e ruido. SEMPRE de execucao real, NUNCA de texto inventado; a "
    "prova de vuln vem DEPOIS de confirmar. PoC WEB: por padrao captura o ESTADO ATUAL do "
    "agent-browser (ou passe `url` para reabrir um GET simples). PoC NAO-WEB "
    "(RCE/RDP/SSH/SMB/banco/flag/shell): passe `command` - ele RODA no sandbox e a saida REAL "
    "vira um print de terminal (janela de xterm de verdade quando disponivel). NUNCA "
    "fotografe acesso nao-web num navegador vazio: sai em branco.",
)
def screenshot(
    name: str,
    finding_id: str = "",
    url: str = "",
    command: str = "",
) -> str:
    ctx = current_context()
    if ctx.sandbox is None:
        return "[erro] sandbox indisponivel nesta sessao."

    safe = _SAFE.sub("_", name).strip("_") or "poc"
    remote = f"/work/evidence/{safe}.png"

    # --- PoC NAO-WEB: RODA o comando (execucao REAL) e printa um terminal de verdade --
    # Nao ha caminho de "texto fornecido pelo agente": a prova vem SEMPRE da execucao.
    if command:
        if ctx.target_gate and ctx.scope is not None:
            gate = check_command(command, ctx.scope)
            if not gate.allowed:
                return f"[scope:deny] {gate.reason}"
        proof = ctx.sandbox.exec(command, timeout=120)
        info = ctx.sandbox.exec(
            'printf "%s@%s uid=%s" "$(id -un)" "$(hostname)" "$(id -u)"', timeout=10
        )
        ts = time.strftime("%Y-%m-%d %H:%M:%S %Z")
        proof_text = (
            f"$ {command}\n\n"
            f"{proof.output or '(sem saida)'}\n\n"
            f"[exit {proof.exit_code}]  {(info.output or '').strip()}  {ts}"
        )
        ctx.sandbox.exec("mkdir -p /work/evidence", timeout=10)
        if not _capture_terminal(ctx, name, proof_text, remote):
            return (
                "[screenshot:falha] nao consegui gravar o print do terminal. A saida real "
                "da execucao foi:\n" + proof_text[:700]
            )
        return _persist(ctx, safe, remote, finding_id)

    # --- PoC WEB: reabre `url` ou fotografa a pagina JA aberta ------------------------
    if url:
        if ctx.target_gate and ctx.scope is not None:
            gate = check_command(f"agent-browser open {url}", ctx.scope)
            if not gate.allowed:
                return f"[scope:deny] {gate.reason}"
        nav = (
            f"agent-browser open {shlex.quote(url)} "
            "&& (agent-browser wait --load networkidle 2>/dev/null "
            "|| agent-browser wait --load load 2>/dev/null || true) "
            "&& agent-browser wait 1500 >/dev/null 2>&1 && "
        )
    else:
        nav = (
            "(agent-browser wait --load networkidle 2>/dev/null || true) "
            "&& agent-browser wait 800 >/dev/null 2>&1 && "
        )

    cmd = f"mkdir -p /work/evidence && {nav}agent-browser screenshot --full {shlex.quote(remote)}"
    result = ctx.sandbox.exec(cmd, timeout=120)
    if result.exit_code != 0:
        return f"[screenshot:falha] exit={result.exit_code}\n{result.output or '(sem saida)'}"

    png_size = _probe_png_size(ctx, remote)
    if 0 < png_size < _MIN_PNG_BYTES:
        return (
            f"[screenshot:branco] a captura saiu em branco ({png_size}B): o navegador nao "
            "tinha uma pagina do PoC renderizada. NAO gravei prova inutil. Para PoC WEB, "
            "passe url=<pagina do PoC>. Para PoC NAO-WEB (RDP/SSH/SMB/banco/flag), passe "
            "command=<comando que prova o acesso>."
        )
    return _persist(ctx, safe, remote, finding_id)


@tool(
    "proxy_flows",
    "Lista as ultimas requisicoes HTTP/HTTPS capturadas pelo proxy de evidencia "
    "(para acompanhar o trafego gerado nos testes).",
)
def proxy_flows(limit: int = 30) -> str:
    ctx = current_context()
    if ctx.recorder is None or ctx.sandbox is None:
        return "[proxy] proxy de evidencia desligado nesta sessao."
    # O proxy roda DENTRO do sandbox; le os flows capturados de la.
    flows = ctx.sandbox.recent_flows(limit)
    if not flows:
        return "[proxy] nenhum trafego capturado ainda."
    out = []
    for f in flows:
        ct = str(f.get("content_type", "") or "")
        out.append(
            f"{f.get('status', '?')} {f.get('method', '?')} {f.get('url', '')} "
            f"({f.get('resp_len', 0)}B {ct.split(';')[0]})".rstrip()
        )
    return "\n".join(out)
