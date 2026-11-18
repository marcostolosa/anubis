"""Tool `shell` - executa comandos DENTRO do sandbox (nunca no host).

A execução real vai pelo ``anubis.sandbox`` (Docker exec). Antes de rodar, os
guarda-rails da camada ⑥ (``anubis.guard``) sao aplicados em ordem: approval gate
(regra/decisor), controle de ruido (anti-repeticao) e orcamento de comandos.
Comandos barrados por qualquer gate nao chegam ao sandbox.
"""

from __future__ import annotations

from anubis.guard import approval
from anubis.guard.target_gate import check_command
from anubis.tools.base import tool
from anubis.tools.context import current_context


@tool("shell", "Executa um comando no sandbox Kali e retorna stdout/stderr.")
def shell(command: str, timeout: int = 120) -> str:
    ctx = current_context()

    # (1) approval gate: regra/decisor.
    verdict = approval.check(command, ctx.approval_policy)
    if not verdict.allowed:
        return f"[approval:{verdict.decision.value}] comando recusado " \
               f"({verdict.decider.value}): {verdict.reason}"

    # (2) controle de ruido: anti-repeticao / anti-flooding.
    if ctx.noise is not None:
        noise = ctx.noise.check(command)
        if not noise.allowed:
            return f"[noise:deny] comando recusado: {noise.reason}"

    # (3) orcamento de comandos do scan.
    if ctx.budget is not None and not ctx.budget.charge_command():
        return "[budget:deny] orçamento de comandos do scan esgotado."

    # (4) target gate: escopo do engajamento barra destino fora, comando a comando.
    # Sem isso o guard só valida a entrada do scan e um host fora de escopo
    # digitado no meio da execução passaria.
    if ctx.target_gate and ctx.scope is not None:
        gate = check_command(command, ctx.scope)
        if not gate.allowed:
            return f"[scope:deny] {gate.reason}"

    if ctx.sandbox is None:
        return "[erro] sandbox indisponível nesta sessão."

    result = ctx.sandbox.exec(command, timeout=timeout)
    body = result.output or "(sem saída)"
    return f"[exit={result.exit_code}]\n{body}"
