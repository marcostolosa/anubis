"""Tool `shell` - executa comandos DENTRO do sandbox (nunca no host).

A execução real vai pelo ``anubis.sandbox`` (Docker exec). Antes de rodar, os
guarda-rails da camada ⑥ (``anubis.guard``) sao aplicados em ordem: approval gate
(regra/decisor), controle de ruido (anti-repeticao) e orcamento de comandos.
Comandos barrados por qualquer gate nao chegam ao sandbox.
"""

from __future__ import annotations

import shlex
import time
from dataclasses import dataclass

from anubis.guard import approval
from anubis.guard.cred_lane import lane_key
from anubis.guard.self_kill import check_self_kill
from anubis.guard.target_gate import check_command, resolve_host_ips
from anubis.tools.base import tool
from anubis.tools.context import ToolContext, current_context

#: Palavras que o operador usa para APROVAR um comando pausado em HITL.
_APPROVE_WORDS = ("aprovar", "aprovo", "aprovado", "approve", "sim", "ok", "autorizo", "pode")
#: Prefixos que aprovam COM edicao de argumentos: "aprovar: <novo comando>".
_EDIT_PREFIXES = ("aprovar:", "approve:", "editar:", "edit:")


@dataclass
class _HitlDecision:
    approved: bool
    command: str
    message: str = ""


def _decide(reply: str) -> tuple[str, str | None]:
    """Interpreta a resposta do operador: ('approve'|'reject'|'edit', comando?)."""
    r = reply.strip()
    low = r.lower()
    for p in _EDIT_PREFIXES:
        if low.startswith(p):
            return ("edit", r.split(":", 1)[1].strip())
    if any(low == w or low.startswith(w + " ") for w in _APPROVE_WORDS):
        return ("approve", None)
    return ("reject", None)


def _await_hitl(
    ctx: ToolContext, command: str, verdict: approval.ApprovalResult, timeout_s: int = 1800
) -> _HitlDecision:
    """Pausa um comando de alto impacto e aguarda a decisao do operador.

    Emite ``hitl_interrupt`` no console. Com canal (portal): bloqueia ate aprovar /
    rejeitar / editar, ou o operador encerrar. Sem canal (CLI/sub-agente sem
    operador): FALHA FECHADO - acao de alto impacto nao roda sem aprovacao humana.
    """
    risk = verdict.reason or "acao de alto impacto"
    if ctx.events is not None:
        ctx.events.emit("hitl_interrupt", command=command, risk=risk, agent=ctx.agent_name)
    if ctx.poll_inbox is None:
        return _HitlDecision(
            False,
            command,
            f"[hitl:deny] {risk}: exige aprovacao do operador e nao ha canal nesta "
            "sessao. Peca aprovacao ao operador ou use uma abordagem menos intrusiva.",
        )
    deadline = time.monotonic() + max(1, int(timeout_s))
    while time.monotonic() < deadline:
        if ctx.should_terminate is not None and ctx.should_terminate():
            return _HitlDecision(False, command, "[hitl:deny] sessao encerrada antes da aprovacao.")
        for reply in ctx.poll_inbox():
            if not reply.strip():
                continue
            kind, edited = _decide(reply)
            if kind == "approve":
                return _HitlDecision(True, command)
            if kind == "edit" and edited:
                return _HitlDecision(True, edited)
            return _HitlDecision(
                False, command, f"[hitl:deny] rejeitado pelo operador: {reply.strip()}"
            )
        time.sleep(1.0)
    return _HitlDecision(
        False, command, f"[hitl:deny] sem aprovacao do operador no tempo previsto ({risk})."
    )


def _in_workdir(command: str, workdir: str | None) -> str:
    """Faz o comando rodar a partir do workdir PERSISTENTE do agente.

    O sandbox e stateless (cada ``exec`` reinicia o CWD), entao sem isto o agente
    gasta token recriando pasta e redescobrindo onde esta a cada comando. Com o
    workdir setado, o comando nasce dentro dele (criado se faltar) e artefatos com
    caminho relativo persistem entre chamadas. O ``cd`` do proprio comando ainda
    funciona (roda depois); so o estado (CWD/variaveis/venv) e que nao atravessa
    comandos, porque cada ``exec`` e um processo novo. Aplicado DEPOIS dos gates, so
    na borda do ``exec``, para os guards (approval/self-kill/escopo/raia) sempre
    verem o comando original.
    """
    if not workdir:
        return command
    wd = shlex.quote(workdir)
    return f"mkdir -p {wd} && cd {wd} || exit 1\n{command}"


@tool("shell", "Executa um comando no sandbox e retorna stdout/stderr.")
def shell(command: str, timeout: int = 300) -> str:
    ctx = current_context()

    # (1) approval gate: regra/decisor.
    verdict = approval.check(command, ctx.approval_policy)
    if verdict.decision is approval.Decision.DENY:
        return f"[approval:deny] comando recusado ({verdict.decider.value}): {verdict.reason}"
    if verdict.decision is approval.Decision.CONFIRM:
        # HITL deterministico: acao de alto impacto pausa e espera o operador.
        decision = _await_hitl(ctx, command, verdict)
        if not decision.approved:
            return decision.message
        command = decision.command  # pode ter sido editado na aprovacao

    # (1b) anti auto-kill: pkill -f / killall de wrapper mata o proprio sh -c no
    # sandbox. Checado DEPOIS do approval (o comando pode ter sido editado em HITL).
    self_kill = check_self_kill(command)
    if not self_kill.allowed:
        return f"[selfkill:deny] {self_kill.reason}"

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
    scope_note = ""
    if ctx.target_gate and ctx.scope is not None:
        # Resolve PELO SANDBOX primeiro (onde o vhost/VPN resolve, ex.: HTB), com
        # fallback para a DNS do host. Isso (a) autoriza em tempo real um vhost que
        # resolve para o IP in-scope e (b) barra DNS rebinding (host -> IP bloqueado).
        def _resolver(host: str) -> list[str]:
            if ctx.sandbox is not None:
                ips = ctx.sandbox.resolve_host(host)
                if ips:
                    return ips
            return resolve_host_ips(host)

        gate = check_command(
            command, ctx.scope, resolver=_resolver, allow_web=ctx.allow_web_research
        )
        if gate.auto_scoped:
            scope_note = (
                "[scope] autorizado(s) em tempo real (resolve(m) para o IP do alvo): "
                + ", ".join(gate.auto_scoped)
                + "\n"
            )
        if not gate.allowed:
            return f"[scope:deny] {gate.reason}"

    if ctx.sandbox is None:
        return "[erro] sandbox indisponível nesta sessão."

    # (5) raia de credencial: se o comando e brute/spray, reivindica a raia
    # ``servico@host`` enquanto roda. Outro worker na MESMA raia e recusado (nao
    # enfileirado), evitando dois brutes concorrentes e lockout de conta.
    lane = lane_key(command)
    registry = ctx.runtime.lane_registry if ctx.runtime is not None else None
    # Workdir persistente do agente: aplicado so aqui, na borda do exec, para os gates
    # acima terem visto o comando ORIGINAL.
    to_run = _in_workdir(command, ctx.workdir)
    if lane is not None and registry is not None:
        owner = registry.try_acquire(lane, ctx.agent_name)
        if owner is not None:
            return (
                f"[lane:deny] a raia de credencial {lane} ja esta sendo brutada por "
                f"'{owner}'. Espere ele terminar ou ataque outro servico/host (uma "
                "tentativa por raia evita lockout de conta e esgotar o recurso)."
            )
        try:
            result = ctx.sandbox.exec(to_run, timeout=timeout)
        finally:
            registry.release(lane, ctx.agent_name)
    else:
        result = ctx.sandbox.exec(to_run, timeout=timeout)

    body = result.output or "(sem saída)"
    return f"{scope_note}[exit={result.exit_code}]\n{body}"
