"""Raia de credencial (``anubis.guard.cred_lane``): chave de brute + registro.

Cobre a derivacao de ``servico@host`` dos comandos de brute/spray e a posse
exclusiva da raia entre threads (impede dois brutes concorrentes no mesmo alvo).
"""

from __future__ import annotations

import pytest

from anubis.guard.cred_lane import CredentialLaneRegistry, lane_key


@pytest.mark.parametrize(
    ("command", "expected"),
    [
        ("hydra -l admin -P rockyou.txt ssh://10.10.10.5", "ssh@10.10.10.5"),
        ("hydra -l admin -P rockyou.txt 10.10.10.5 ssh", "ssh@10.10.10.5"),
        ("medusa -h dc01.example.com -u admin -P list.txt -M smb", "smb@dc01.example.com"),
        ("ncrack -p 22 ssh://target.htb", "ssh@target.htb"),
        ("patator ssh_login host=10.0.0.9 user=root password=FILE0 0=rockyou.txt", "ssh@10.0.0.9"),
        ("nxc smb 10.10.10.5 -u users.txt -p passwords.txt", "smb@10.10.10.5"),
        ("crackmapexec winrm box.htb -u u -p rockyou.txt", "winrm@box.htb"),
    ],
)
def test_lane_key_extrai_servico_host(command: str, expected: str) -> None:
    assert lane_key(command) == expected


@pytest.mark.parametrize(
    "command",
    [
        "nmap -sV 10.10.10.5",
        "gobuster dir -u http://alvo",
        "nxc smb 10.10.10.5 -u admin -p Senha123",  # credencial unica: enum, nao brute
        "hydra -h",  # sem alvo identificavel: fail-open
        "",
        "echo hydra ssh://10.0.0.1",  # argv[0]=echo, nao e brute
    ],
)
def test_lane_key_none_quando_nao_e_brute(command: str) -> None:
    assert lane_key(command) is None


def test_registry_posse_exclusiva_e_liberacao() -> None:
    reg = CredentialLaneRegistry()
    assert reg.try_acquire("ssh@10.10.10.5", "recon-1") is None  # pegou
    # outro worker na MESMA raia e recusado (devolve o dono atual)
    assert reg.try_acquire("ssh@10.10.10.5", "recon-2") == "recon-1"
    # mesmo worker e idempotente
    assert reg.try_acquire("ssh@10.10.10.5", "recon-1") is None
    # outra raia e livre
    assert reg.try_acquire("ftp@10.10.10.5", "recon-2") is None
    # apos liberar, a raia volta a ficar disponivel
    reg.release("ssh@10.10.10.5", "recon-1")
    assert reg.owner_of("ssh@10.10.10.5") is None
    assert reg.try_acquire("ssh@10.10.10.5", "recon-2") is None


def test_registry_release_so_do_dono() -> None:
    reg = CredentialLaneRegistry()
    reg.try_acquire("smb@dc", "a")
    reg.release("smb@dc", "b")  # nao e o dono: no-op
    assert reg.owner_of("smb@dc") == "a"
