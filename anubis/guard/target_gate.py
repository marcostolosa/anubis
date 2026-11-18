"""Target gate - camada ⑥: barra destino fora de escopo durante a execução.

O ``Scope`` é checado no início do scan (``anubis.core.runner._authorize``).
Isso protege a entrada, não o meio: um ``curl`` para host fora de escopo
digitado no turno 30 passaria. Este módulo é o gate por comando, aplicado pelo
tool ``shell`` antes de qualquer coisa chegar ao sandbox.

Regras, na ordem:

1. ``out_of_scope`` tem precedência absoluta (nega).
2. Depois precisa casar ``in_scope``.
3. Host de infraestrutura de toolchain (registries, repositórios de SO, mirrors
   de ferramenta) é liberado quando ``allow_infra`` - instalar pacote não é
   atacar alvo.
4. Comando sem destino de rede (``ls``, ``semgrep --config auto .``) passa.
5. Empate vira negação: token que parece host e não é reconhecido não passa.

O gate é *best-effort* por análise do argv: um comando que construa o host em
runtime (``printf 'evil' | xargs curl``) escapa da heurística. A fronteira de
rede do sandbox (``SandboxSettings.network``) é a defesa em profundidade para
esse caso; o gate é a primeira, não a única.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field

from anubis.guard.scope import Scope

#: Hosts de toolchain liberados mesmo fora do escopo: instalar ferramenta,
#: resolver dependência e atualizar o Kali não é tocar no alvo.
INFRA_ALLOWLIST: frozenset[str] = frozenset(
    {
        "localhost",
        "127.0.0.1",
        "::1",
        "0.0.0.0",  # noqa: S104 - valor da allowlist, não bind de socket
        "github.com",
        "raw.githubusercontent.com",
        "objects.githubusercontent.com",
        "codeload.github.com",
        "gitlab.com",
        "pypi.org",
        "files.pythonhosted.org",
        "registry.npmjs.org",
        "npmjs.com",
        "proxy.golang.org",
        "sum.golang.org",
        "crates.io",
        "static.crates.io",
        "rubygems.org",
        "repo.anaconda.com",
        "conda.anaconda.org",
        "kali.download",
        "http.kali.org",
        "deb.debian.org",
        "security.debian.org",
        "archive.ubuntu.com",
        "security.ubuntu.com",
        "download.docker.com",
        "registry-1.docker.io",
        "auth.docker.io",
        "production.cloudflare.docker.com",
        "projectdiscovery.io",
        "docs.projectdiscovery.io",
        "api.github.com",
    }
)

#: Extensões que nunca são TLD: evita tratar ``report.json`` como host.
NON_HOST_SUFFIXES: frozenset[str] = frozenset(
    """json txt yaml yml xml md html htm csv tsv log py js mjs ts tsx jsx sh bash
    zsh conf cfg ini toml pem key crt pcap pcapng sql db sqlite zip gz tgz bz2 xz
    tar png jpg jpeg gif svg pdf sarif bak tmp out err lock map wasm dex apk exe
    dll so dylib php rb go rs java class jar""".split()
)

URL_RE = re.compile(r"\b(?:https?|wss?|ftp)://[^\s\"'`<>|;]+", re.IGNORECASE)
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
HOSTNAME_RE = re.compile(
    r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b", re.IGNORECASE
)
#: separadores que indicam que o token faz parte de um caminho, não de um host
PATH_PREFIXES = ("/", "\\", "@", "~", ".")


@dataclass
class GateVerdict:
    allowed: bool
    reason: str
    offenders: list[str] = field(default_factory=list)
    targets: list[str] = field(default_factory=list)


def _normalize(token: str) -> str:
    return token.strip().strip("\"'`,;()[]{}").rstrip(".")


def _looks_like_path(command: str, start: int) -> bool:
    """Token precedido por separador de caminho (``/tmp/x.json``) não é host."""
    i = start - 1
    while i >= 0 and command[i] in " \t":
        i -= 1
    return i >= 0 and command[i] in PATH_PREFIXES


def _is_hostname(token: str) -> bool:
    suffix = token.rsplit(".", 1)[-1].lower()
    if suffix in NON_HOST_SUFFIXES:
        return False
    return HOSTNAME_RE.fullmatch(token) is not None


def extract_targets(command: str) -> list[str]:
    """Extrai destinos de rede do comando, na ordem em que aparecem."""
    found: list[tuple[int, str]] = []

    for match in URL_RE.finditer(command):
        netloc = match.group(0).split("://", 1)[1].split("/", 1)[0]
        netloc = netloc.rstrip(".,;)\"'`")
        netloc = netloc.rsplit("@", 1)[-1]  # user:pass@host
        if netloc.startswith("["):  # IPv6 literal [::1]:8080
            host = netloc[1:].split("]", 1)[0]
        elif netloc.count(":") == 1:  # host:port
            host = netloc.split(":", 1)[0]
        else:
            host = netloc
        if host:
            found.append((match.start(), host.lower()))

    for match in IPV4_RE.finditer(command):
        if _looks_like_path(command, match.start()):
            continue
        found.append((match.start(), match.group(0)))

    for match in HOSTNAME_RE.finditer(command):
        token = _normalize(match.group(0))
        if not _is_hostname(token):
            continue
        if _looks_like_path(command, match.start()):
            continue
        found.append((match.start(), token.lower()))

    seen: set[str] = set()
    out: list[str] = []
    for _, host in sorted(found):
        if host not in seen:
            seen.add(host)
            out.append(host)
    return out


def _is_infra(host: str) -> bool:
    if host in INFRA_ALLOWLIST:
        return True
    try:
        if ipaddress.ip_address(host).is_loopback:
            return True
    except ValueError:
        pass
    return False


def check_command(command: str, scope: Scope | None, allow_infra: bool = True) -> GateVerdict:
    """Decide se ``command`` pode tocar a rede a partir do escopo.

    ``scope is None`` libera (configuração sem RoE, ex.: lab local) - quem exige
    RoE é ``runner._authorize``, não este gate.
    """
    if scope is None:
        return GateVerdict(allowed=True, reason="sem escopo carregado - gate inativo")

    targets = extract_targets(command)
    if not targets:
        return GateVerdict(allowed=True, reason="nenhum destino de rede no comando")

    offenders: list[str] = []
    for host in targets:
        if allow_infra and _is_infra(host):
            continue
        if not scope.allows(host):
            offenders.append(host)

    if offenders:
        return GateVerdict(
            allowed=False,
            reason=(
                "destino fora do escopo autorizado: "
                + ", ".join(sorted(offenders))
                + " - recusado por guard.scope (out_of_scope tem precedência)"
            ),
            offenders=sorted(offenders),
            targets=targets,
        )
    return GateVerdict(allowed=True, reason="todos os destinos in-scope", targets=targets)
