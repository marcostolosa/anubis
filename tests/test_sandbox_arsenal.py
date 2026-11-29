"""Contrato do arsenal do sandbox: garante que as ferramentas que o produto
promete (e que as skills mandam o agente usar) estao de fato instaladas na imagem.

Regra de negocio: uma skill nunca pode mandar usar uma tool que nao existe no
sandbox, e o arsenal nucleo nao pode sumir do Dockerfile sem o teste quebrar.
Este teste e estatico (le o Dockerfile), nao builda a imagem.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from anubis.skills.loader import load_skill

DOCKERFILE = Path(__file__).resolve().parents[1] / "containers" / "sandbox" / "Dockerfile"

# Nome visivel -> token que PRECISA aparecer no Dockerfile (pacote apt, binario do
# `go install`, nome do instalador ou flag de versao). Escolhas explicitas do dono
# do produto: recon/web/brute/scan/exploracao/cloud/IaC/browser.
ARSENAL: dict[str, str] = {
    # rede / recon basico
    "nmap": "nmap",
    "nc (netcat)": "netcat-openbsd",
    "telnet": "telnet",
    "whois": "whois",
    "dig (dnsutils)": "dnsutils",
    "curl": "curl",
    "wget": "wget",
    # dev / runtime
    "git": "git",
    "ripgrep": "ripgrep",
    "jq": "jq",
    "python3": "python3",
    "node": "NODE_VERSION",
    "playwright": "playwright",
    # web / scan
    "nikto": "nikto",
    "sqlmap": "sqlmap",
    "nuclei": "nuclei",
    "gobuster": "gobuster",
    "ffuf": "ffuf",
    # brute / cracking
    "hydra": "hydra",
    "medusa": "medusa",
    "ncrack": "ncrack",
    "john": "john",
    "hashcat": "hashcat",
    # exploracao
    "metasploit": "msfconsole",
    # cloud / IaC / orquestracao
    "aws": "awscli",
    "gcloud": "google-cloud-cli",
    "kubectl": "kubectl",
    "terraform": "terraform",
    # privilege escalation local de host (servido de /opt/privesc)
    "linpeas (PEASS-ng)": "linpeas.sh",
    "winpeas (PEASS-ng)": "winPEASx64.exe",
    "winpeas .ps1": "winPEAS.ps1",
    "winpeas .bat": "winPEAS.bat",
    "pspy64": "pspy64",
    "pspy32": "pspy32",
    "PrintSpoofer": "PrintSpoofer64.exe",
    "GodPotato": "GodPotato-NET4.exe",
    "JuicyPotatoNG": "JuicyPotatoNG",
    "Seatbelt": "Seatbelt.exe",
    "SharpUp": "SharpUp.exe",
    "linux-exploit-suggester (LES2)": "linux-exploit-suggester.sh",
    "wesng": "wesng",
}

# Tools da sua lista que ganharam playbook proprio nesta familia.
TOOLING_SKILLS_NOVAS = ("metasploit", "terraform", "playwright", "peass", "pspy", "potato")

# Skills de tecnica (tech/) que ganharam playbook proprio nesta familia.
TECH_SKILLS_NOVAS = ("linux-privesc", "windows-privesc")

# Contrato skill<->binario: cada tecnica de privesc que a skill manda usar PRECISA
# ter o binario/script correspondente servido pelo sandbox (/opt/privesc). Uma skill
# nunca pode mandar usar uma tool que nao existe na imagem.
PRIVESC_SKILL_BINARIO: tuple[tuple[str, str, str], ...] = (
    # (skill, termo citado no corpo da skill, token do arsenal no Dockerfile)
    ("linux-privesc", "linpeas", "linpeas.sh"),
    ("linux-privesc", "pspy", "pspy64"),
    ("linux-privesc", "linux-exploit-suggester", "linux-exploit-suggester.sh"),
    ("windows-privesc", "winPEAS", "winPEASx64.exe"),
    ("windows-privesc", "PrintSpoofer", "PrintSpoofer64.exe"),
    ("windows-privesc", "GodPotato", "GodPotato-NET4.exe"),
    ("windows-privesc", "JuicyPotatoNG", "JuicyPotatoNG"),
    ("windows-privesc", "Seatbelt", "Seatbelt.exe"),
    ("windows-privesc", "SharpUp", "SharpUp.exe"),
    ("windows-privesc", "wes.py", "wesng"),
)


@pytest.fixture(scope="module")
def dockerfile_text() -> str:
    assert DOCKERFILE.is_file(), f"Dockerfile do sandbox ausente: {DOCKERFILE}"
    return DOCKERFILE.read_text(encoding="utf-8")


@pytest.mark.parametrize("tool,token", sorted(ARSENAL.items()))
def test_arsenal_presente_no_dockerfile(dockerfile_text: str, tool: str, token: str) -> None:
    """Cada ferramenta escolhida precisa estar instalada na imagem do sandbox."""
    assert token in dockerfile_text, (
        f"'{tool}' sumiu do sandbox: token '{token}' nao esta mais no Dockerfile. "
        f"Se removeu a tool, remova tambem a skill correspondente."
    )


@pytest.mark.parametrize("nome", TOOLING_SKILLS_NOVAS)
def test_skill_de_tooling_existe_e_tem_binario(dockerfile_text: str, nome: str) -> None:
    """Toda skill de tooling precisa de um binario real por tras no sandbox."""
    skill = load_skill(nome)
    assert skill is not None, f"skill de tooling ausente: {nome}"
    assert skill.family == "tooling", f"{nome} deveria estar em skills/tooling/"
    # O nome da skill (ou o binario que ela documenta) tem que aparecer no Dockerfile.
    token = {
        "metasploit": "msfconsole",
        "terraform": "terraform",
        "playwright": "playwright",
        "peass": "linpeas.sh",
        "pspy": "pspy64",
        "potato": "PrintSpoofer64.exe",
    }[nome]
    assert token in dockerfile_text, f"skill '{nome}' sem tool no sandbox ('{token}')"


@pytest.mark.parametrize("nome", TECH_SKILLS_NOVAS)
def test_skill_de_tecnica_privesc_existe(nome: str) -> None:
    """As skills de privesc local de host existem em tech/ e sao carregaveis."""
    skill = load_skill(nome)
    assert skill is not None, f"skill de tecnica ausente: {nome}"
    assert skill.family == "tech", f"{nome} deveria estar em skills/tech/"
    assert skill.category == "privilege-escalation", f"{nome} com category errada"


@pytest.mark.parametrize("skill_nome,termo,token", PRIVESC_SKILL_BINARIO)
def test_privesc_skill_mapeia_binario_do_arsenal(
    dockerfile_text: str, skill_nome: str, termo: str, token: str
) -> None:
    """Toda tool que a skill de privesc manda usar precisa existir no sandbox:
    o termo aparece no corpo da skill E o binario/script esta no Dockerfile."""
    skill = load_skill(skill_nome)
    assert termo in skill.body, f"'{termo}' nao citado em {skill_nome}"
    assert token in dockerfile_text, (
        f"skill '{skill_nome}' cita '{termo}' mas o arsenal '{token}' nao esta no Dockerfile"
    )


def test_apt_resiliente_nao_regride(dockerfile_text: str) -> None:
    """A resiliencia de apt (fallback entre mirrors) nao pode ser revertida: um
    mirror do Ubuntu fora nao pode voltar a derrubar o build inteiro."""
    assert "mirror+file:" in dockerfile_text, "fallback de mirror (mirror+file) sumiu do apt"
    assert "anubis-mirrors.txt" in dockerfile_text, "lista de mirrors do apt sumiu"
    assert "Acquire::Retries" in dockerfile_text, "retries do apt sumiram"


def test_sandbox_e_ubuntu_nao_kali(dockerfile_text: str) -> None:
    """Consolidacao da imagem: base Ubuntu, sem resquicio do sandbox Kali antigo."""
    assert "FROM ubuntu:24.04" in dockerfile_text, "base do runtime deveria ser ubuntu:24.04"
    assert "kalilinux" not in dockerfile_text.lower(), "resquicio de base Kali no Dockerfile"
