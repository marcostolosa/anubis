"""Camada ⑥ - guard anti auto-kill no sandbox.

O ``shell`` roda cada comando como ``timeout --signal=KILL <t> /bin/sh -c
"<comando>"`` e o container se mantem vivo com ``sleep infinity`` (PID 1). Um
``pkill -f <padrao>`` casa a cmdline INTEIRA: como o proprio ``sh -c "<comando>"``
contem o padrao (ele esta escrito ali), o pkill mata o shell que o roda - foi a
causa de 66 auto-kills na auditoria dos scans. ``killall sleep`` / ``killall sh``
(e variantes) matam o keepalive ou o shell e derrubam o processo.

Este guard e deterministico e puro (sem rede, sem sandbox): recebe o texto do
comando e decide. Ele NAO e a fronteira de seguranca (o sandbox e); e higiene que
impede o agente de se matar sozinho. A remediacao e matar por PID (skill
``tooling/sandbox-ops``): guardar ``$!`` num PID file e ``kill "$(cat pid)"``.
"""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass

#: Nomes de processo cujo kill derruba o proprio comando ou o container: o shell
#: do ``sh -c``, o ``timeout`` que o embrulha e o ``sleep infinity`` do keepalive.
_WRAPPER_PROCS: frozenset[str] = frozenset(
    {"sh", "bash", "dash", "ash", "zsh", "-sh", "timeout", "sleep"}
)

#: Operadores que separam comandos simples numa linha de shell.
_SPLIT = re.compile(r"\|\||&&|[;|&\n]")

_REMEDIATION = (
    "mate por PID, nao por padrao: rode o job em background guardando o PID "
    '(`cmd & echo $! > job.pid`) e finalize com `kill "$(cat job.pid)"` '
    "(veja a skill tooling/sandbox-ops). `pkill -f`/`pgrep -f` casam a cmdline "
    "inteira e matam o proprio `sh -c` no sandbox."
)


@dataclass(frozen=True)
class SelfKillVerdict:
    """Veredito do guard: ``allowed=False`` barra o comando antes do sandbox."""

    allowed: bool
    reason: str = ""


def _simple_commands(command: str) -> list[list[str]]:
    """Quebra a linha em comandos simples e tokeniza cada um (tolerante a aspas)."""
    out: list[list[str]] = []
    for piece in _SPLIT.split(command):
        piece = piece.strip()
        if not piece:
            continue
        try:
            tokens = shlex.split(piece)
        except ValueError:
            tokens = piece.split()  # aspas desbalanceadas: melhor esforco
        if tokens:
            out.append(tokens)
    return out


def _has_f_flag(flags: list[str]) -> bool:
    """True se algum flag curto antes do padrao tiver ``f`` (``-f``, ``-af``, ``-nf``)."""
    for tok in flags:
        if tok.startswith("-") and not tok.startswith("--") and "f" in tok[1:]:
            return True
        if tok == "--full":
            return True
    return False


def check_self_kill(command: str) -> SelfKillVerdict:
    """Barra ``pkill -f``/``pgrep -f`` e kill de processo-wrapper (auto-kill)."""
    for tokens in _simple_commands(command):
        name = tokens[0].rsplit("/", 1)[-1]  # ignora caminho (ex.: /usr/bin/pkill)
        rest = tokens[1:]

        if name in ("pkill", "pgrep"):
            flags = [t for t in rest if t.startswith("-")]
            if _has_f_flag(flags):
                return SelfKillVerdict(
                    False,
                    f"`{name} -f` casa a cmdline inteira e mata o proprio sh -c "
                    f"no sandbox (auto-kill): {_REMEDIATION}",
                )
            targets = [t for t in rest if not t.startswith("-")]
            hit = next((t for t in targets if t in _WRAPPER_PROCS), None)
            if hit is not None:
                return SelfKillVerdict(
                    False,
                    f"`{name} {hit}` mata o shell/keepalive do sandbox (auto-kill): "
                    f"{_REMEDIATION}",
                )
        elif name == "killall":
            targets = [t for t in rest if not t.startswith("-")]
            hit = next((t for t in targets if t in _WRAPPER_PROCS), None)
            if hit is not None:
                return SelfKillVerdict(
                    False,
                    f"`killall {hit}` mata o shell/keepalive do sandbox (auto-kill): "
                    f"{_REMEDIATION}",
                )

    return SelfKillVerdict(True)
