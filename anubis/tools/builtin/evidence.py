"""Tools de evidencia (camada 4/5): captura de PoC e visao do trafego.

- ``screenshot``: tira um print REAL do PoC via Chrome headless (agent-browser)
  dentro do sandbox, copia a imagem para o diretorio de evidencia do run no host
  e (opcional) vincula ao finding no recorder. E a prova visual que vai pro report.
- ``proxy_flows``: devolve as ultimas requisicoes HTTP/HTTPS capturadas pelo proxy
  de evidencia, para o agente/LLM acompanhar o trafego gerado nos testes.
"""

from __future__ import annotations

import re
import shlex

from anubis.guard.target_gate import check_command
from anubis.tools.base import tool
from anubis.tools.context import current_context

_SAFE = re.compile(r"[^A-Za-z0-9._-]")

#: Abaixo disto um PNG de pagina inteira e quase certamente uma tela BRANCA (navegador
#: em about:blank) - avisamos o agente para renavegar em vez de gravar prova inutil.
_MIN_PNG_BYTES = 3000


@tool(
    "screenshot",
    "Captura um screenshot REAL do PoC como evidencia do finding. Tire DEPOIS de "
    "confirmar a vuln: por padrao captura o ESTADO ATUAL do agent-browser (a request/"
    "PoC ja feita que prova o achado). Passe `url` so para reabrir um PoC GET simples.",
)
def screenshot(name: str, finding_id: str = "", url: str = "") -> str:
    ctx = current_context()
    if ctx.sandbox is None:
        return "[erro] sandbox indisponivel nesta sessao."

    # Escopo: so quando reabrimos uma url (sem url, capturamos a pagina ja aberta,
    # que o agente navegou sob o gate).
    if url and ctx.target_gate and ctx.scope is not None:
        gate = check_command(f"agent-browser open {url}", ctx.scope)
        if not gate.allowed:
            return f"[scope:deny] {gate.reason}"

    safe = _SAFE.sub("_", name).strip("_") or "poc"
    remote = f"/work/evidence/{safe}.png"
    # Por padrao, screenshot do ESTADO ATUAL (o PoC ja foi executado). Com `url`,
    # reabre e ESPERA renderizar antes de capturar (SPA sem wait sai em branco).
    # screenshot [selector] [path]: caminho POSICIONAL (nao `-o`); `--full` = pagina inteira.
    if url:
        nav = (
            f"agent-browser open {shlex.quote(url)} "
            "&& (agent-browser wait --load networkidle 2>/dev/null "
            "|| agent-browser wait --load load 2>/dev/null || true) "
            "&& agent-browser wait 1500 >/dev/null 2>&1 && "
        )
    else:
        # Sem url, captura a pagina JA aberta - mas deixa ela ASSENTAR, senao uma SPA
        # ainda carregando (ou about:blank) sai em branco.
        nav = (
            "(agent-browser wait --load networkidle 2>/dev/null || true) "
            "&& agent-browser wait 800 >/dev/null 2>&1 && "
        )
    cmd = f"mkdir -p /work/evidence && {nav}agent-browser screenshot --full {shlex.quote(remote)}"
    result = ctx.sandbox.exec(cmd, timeout=120)
    if result.exit_code != 0:
        return f"[screenshot:falha] exit={result.exit_code}\n{result.output or '(sem saida)'}"

    # Captura vazia (tela branca): PNG de pagina uniforme fica minusculo.
    probe = ctx.sandbox.exec(
        f"stat -c %s {shlex.quote(remote)} 2>/dev/null || echo 0", timeout=15
    )
    try:
        png_size = int((probe.output or "0").strip().split()[0])
    except (ValueError, IndexError):
        png_size = 0
    blank = 0 < png_size < _MIN_PNG_BYTES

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
            f"\n[AVISO] imagem muito pequena ({png_size}B): o navegador pode estar em "
            "BRANCO (nenhuma pagina navegada). Recapture passando url=<pagina do PoC>."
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
