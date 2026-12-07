"""Guard anti auto-kill (``anubis.guard.self_kill``).

Garante que ``pkill -f``/``pgrep -f`` e o kill de processo-wrapper (sh, timeout,
sleep keepalive) sejam barrados - a causa dos 66 auto-kills da auditoria - sem
estorvar os kills legitimos por PID.
"""

from __future__ import annotations

import pytest

from anubis.guard.self_kill import check_self_kill


@pytest.mark.parametrize(
    "command",
    [
        "pkill -f nmap",
        "pkill -9 -f hydra",
        "pgrep -f gobuster | xargs kill",
        "pkill --full sqlmap",
        "pkill -af ffuf",
        "/usr/bin/pkill -f feroxbuster",
        "nmap alvo; pkill -f nmap",  # escondido depois de ;
        "pkill sleep",
        "killall sh",
        "pkill -9 timeout",
        "killall -9 bash",
    ],
)
def test_barra_auto_kill(command: str) -> None:
    v = check_self_kill(command)
    assert v.allowed is False
    assert "sandbox-ops" in v.reason  # aponta a remediacao por PID


@pytest.mark.parametrize(
    "command",
    [
        "kill 1234",
        'kill "$(cat job.pid)"',
        "kill -9 4567",
        "pkill nmap",  # por nome, sem -f e sem wrapper: nao e auto-kill
        "pkill -9 hydra",
        "killall nmap",
        "nmap -sV alvo",
        "ps aux | grep hydra",
        "echo pkill -f nada",  # argv[0]=echo, nao pkill
    ],
)
def test_permite_kill_legitimo(command: str) -> None:
    assert check_self_kill(command).allowed is True
