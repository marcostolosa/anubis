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


@tool(
    "screenshot",
    "Captura um screenshot REAL do PoC como evidencia do finding. Tire DEPOIS de "
    "confirmar a vuln. PoC WEB: por padrao captura o ESTADO ATUAL do agent-browser (ou "
    "passe `url` para reabrir um GET simples). PoC NAO-WEB (RDP/SSH/SMB/banco/flag): "
    "passe `command` (roda no sandbox e vira print de terminal) ou `text` (renderiza a "
    "saida que voce ja tem). NUNCA fotografe acesso nao-web num navegador vazio: sai em branco.",
)
def screenshot(
    name: str,
    finding_id: str = "",
    url: str = "",
    command: str = "",
    text: str = "",
) -> str:
    ctx = current_context()
    if ctx.sandbox is None:
        return "[erro] sandbox indisponivel nesta sessao."

    safe = _SAFE.sub("_", name).strip("_") or "poc"
    remote = f"/work/evidence/{safe}.png"
    rendered = bool(command or text)  # evidencia NAO-WEB (print de terminal)

    # --- PoC NAO-WEB: roda/recebe a saida e renderiza como print de terminal ---------
    if command:
        if ctx.target_gate and ctx.scope is not None:
            gate = check_command(command, ctx.scope)
            if not gate.allowed:
                return f"[scope:deny] {gate.reason}"
        proof = ctx.sandbox.exec(command, timeout=120)
        body = proof.output or "(sem saida)"
        meta = f"$ {command}\n{time.strftime('%Y-%m-%d %H:%M:%S %Z')}"
    elif text:
        body = text
        meta = f"(saida fornecida pelo agente)\n{time.strftime('%Y-%m-%d %H:%M:%S %Z')}"

    if rendered:
        src = f"/work/evidence/{safe}.src.html"
        try:
            ctx.sandbox.copy_in(_terminal_html(name, meta, body).encode("utf-8"), src)
        except Exception as exc:  # noqa: BLE001 - copia best-effort
            return (
                "[screenshot:falha] nao consegui preparar o HTML de evidencia: "
                f"{type(exc).__name__}"
            )
        nav = (
            f"agent-browser open file://{src} "
            "&& (agent-browser wait --load load 2>/dev/null || true) "
            "&& agent-browser wait 400 >/dev/null 2>&1 && "
        )
    # --- PoC WEB: reabre `url` ou fotografa a pagina ja aberta -----------------------
    elif url:
        if ctx.target_gate and ctx.scope is not None:
            gate = check_command(f"agent-browser open {url}", ctx.scope)
            if not gate.allowed:
                return f"[scope:deny] {gate.reason}"
        # Reabre e ESPERA renderizar antes de capturar (SPA sem wait sai em branco).
        nav = (
            f"agent-browser open {shlex.quote(url)} "
            "&& (agent-browser wait --load networkidle 2>/dev/null "
            "|| agent-browser wait --load load 2>/dev/null || true) "
            "&& agent-browser wait 1500 >/dev/null 2>&1 && "
        )
    else:
        # Sem url/command/text, captura a pagina JA aberta - mas deixa ela ASSENTAR,
        # senao uma SPA ainda carregando (ou about:blank) sai em branco.
        nav = (
            "(agent-browser wait --load networkidle 2>/dev/null || true) "
            "&& agent-browser wait 800 >/dev/null 2>&1 && "
        )

    cmd = f"mkdir -p /work/evidence && {nav}agent-browser screenshot --full {shlex.quote(remote)}"
    result = ctx.sandbox.exec(cmd, timeout=120)
    if result.exit_code != 0:
        return f"[screenshot:falha] exit={result.exit_code}\n{result.output or '(sem saida)'}"

    # Captura vazia (tela branca): PNG de pagina uniforme fica minusculo. Numa captura de
    # PAGINA (web) isso e prova inutil: NAO persistimos e pedimos a captura certa.
    png_size = _probe_png_size(ctx, remote)
    blank = 0 < png_size < _MIN_PNG_BYTES
    if blank and not rendered:
        return (
            f"[screenshot:branco] a captura saiu em branco ({png_size}B): o navegador "
            "nao tinha uma pagina do PoC renderizada. NAO gravei prova inutil. Para PoC "
            "WEB, passe url=<pagina do PoC>. Para PoC NAO-WEB (RDP/SSH/SMB/banco/flag), "
            "passe command=<comando que prova o acesso> ou text=<saida que prova o acesso>."
        )

    saved = remote
    if ctx.evidence_dir is not None:
        try:
            dest = ctx.evidence_dir / f"{safe}.png"
            ctx.sandbox.copy_out(remote, dest)
            saved = str(dest)
        except Exception as exc:  # noqa: BLE001 - copia best-effort
            saved = f"{remote} (nao copiado p/ host: {type(exc).__name__})"

    if finding_id and ctx.recorder is not None:
        ctx.recorder.bind(finding_id, f"screenshot:{safe}.png")
    ctx.add_note(
        f"screenshot PoC -> {saved}"
        + (f" [finding {finding_id}]" if finding_id else "")
    )
    msg = f"[screenshot] evidencia capturada: {saved}"
    if blank:
        msg += (
            f"\n[AVISO] imagem pequena ({png_size}B): confira se a prova ficou legivel."
        )
    return msg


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
