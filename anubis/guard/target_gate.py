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
from collections.abc import Callable
from dataclasses import dataclass, field

from anubis.guard.scope import Scope

#: Hosts de toolchain liberados mesmo fora do escopo: instalar ferramenta,
#: resolver dependência e atualizar o SO não é tocar no alvo.
INFRA_ALLOWLIST: frozenset[str] = frozenset(
    {
        "localhost",
        "127.0.0.1",
        "::1",
        ".".join(("0", "0", "0", "0")),
        "github.com",
        "raw.githubusercontent.com",
        "objects.githubusercontent.com",
        "codeload.github.com",
        "gitlab.com",
        "pypi.org",
        "files.pythonhosted.org",
        "registry.npmjs.org",
        "npmjs.com",
        "nodejs.org",
        "proxy.golang.org",
        "sum.golang.org",
        "crates.io",
        "static.crates.io",
        "rubygems.org",
        "repo.anaconda.com",
        "conda.anaconda.org",
        "deb.debian.org",
        "security.debian.org",
        "archive.ubuntu.com",
        "security.ubuntu.com",
        "dl.google.com",
        "dl.k8s.io",
        "download.docker.com",
        "registry-1.docker.io",
        "auth.docker.io",
        "production.cloudflare.docker.com",
        "projectdiscovery.io",
        "docs.projectdiscovery.io",
        "api.github.com",
        # Infra de dados das FERRAMENTAS (consultas para FUNCIONAR, nao e atacar alvo
        # nem OSINT): ProjectDiscovery Cloud (cvemap/nuclei/subfinder), bases de CVE e
        # servidor de templates do nuclei. Liberado para todos os agentes.
        "api.pdcp.io",
        "cloud.projectdiscovery.io",
        "templates.nuclei.sh",
        "nvd.nist.gov",
        "services.nvd.nist.gov",
        "cve.org",
        "www.cve.org",
        "cveawg.mitre.org",
        "cve.mitre.org",
        "cve.circl.lu",
    }
)

#: Extensões que nunca são TLD: evita tratar ``report.json`` como host.
NON_HOST_SUFFIXES: frozenset[str] = frozenset(
    """json txt yaml yml xml md html htm csv tsv log py js mjs ts tsx jsx sh bash
    zsh conf cfg ini toml pem key crt pcap pcapng sql db sqlite zip gz tgz bz2 xz
    tar png jpg jpeg gif svg pdf sarif bak tmp out err lock map wasm dex apk exe
    dll so dylib php rb go rs java class jar""".split()
)

#: TLDs de 3+ letras aceitos como host CRU (sem esquema). Sem isto, tokens de codigo
#: ``palavra.palavra`` (``json.tool``, ``os.path.dirname``, ``socket.timeout``,
#: ``s.close``) casavam a regex de hostname e viravam "destino fora do escopo",
#: bloqueando comando legitimo. ccTLDs de 2 letras passam pelo tamanho (todos reais).
#: Inclui TLDs de lab (htb/thm/local/...) usados em treino. Em URL explicita
#: (``http://...``) o host e extraido mesmo fora desta lista.
_COMMON_TLDS: frozenset[str] = frozenset(
    """com net org edu gov mil int info biz name pro mobi asia tel aero coop
    dev app xyz cloud site online store tech space fun icu top club live life
    world shop website blog digital network systems solutions cyou pw
    htb thm local internal test lan corp home box vh intranet localdomain ovpn""".split()
)


def _plausible_tld(tld: str) -> bool:
    """O ultimo rotulo parece um TLD real? (ccTLD de 2 letras ou gTLD/lab conhecido)."""
    return len(tld) == 2 or tld in _COMMON_TLDS

URL_RE = re.compile(r"\b(?:https?|wss?|ftp)://[^\s\"'`<>|;]+", re.IGNORECASE)
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
#: IPv6 cru (fora de URL): candidato amplo; validado por ipaddress p/ cortar
#: falsos positivos (ex.: timestamps 12:34:56). Cobre o alvo `nc 2001:db8::1 80`.
IPV6_RE = re.compile(r"(?:[0-9a-fA-F]{0,4}:){2,}[0-9a-fA-F]{0,4}")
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
    #: Hosts autorizados AGORA como alias (resolveram para um IP in-scope): o vhost
    #: entrou no escopo em tempo real. O tool shell avisa o operador no console.
    auto_scoped: list[str] = field(default_factory=list)


def _normalize(token: str) -> str:
    return token.strip().strip("\"'`,;()[]{}").rstrip(".")


def canonical_ip(token: str) -> str | None:
    """Converte um token numerico (decimal, hex, octal) ou IP cru no IP canonico.

    Fecha o bypass de escopo por encoding: ``http://2130706433`` (=127.0.0.1),
    ``http://0x7f000001`` e o decimal de 169.254.169.254 (=2852039166) nao casavam
    nenhuma regex de host, entao ``extract_targets`` os perdia e o gate liberava.
    Normalizando-os para a forma pontilhada, eles voltam a passar pelo check de escopo.
    Devolve ``None`` quando o token nao e um IP nem um inteiro de IPv4 valido.
    """
    token = token.strip()
    try:
        return str(ipaddress.ip_address(token))
    except ValueError:
        pass
    t = token.lower()
    try:
        if t.startswith("0x"):
            n = int(t, 16)
        elif re.fullmatch(r"0[0-7]+", t):
            n = int(t, 8)
        elif t.isdigit():
            n = int(t)
        else:
            return None
    except ValueError:
        return None
    if 0 <= n <= 0xFFFFFFFF:
        return str(ipaddress.ip_address(n))
    return None


def _is_blocked_ip(host: str) -> bool:
    """IP que so pode ser tocado se estiver EXPLICITAMENTE no escopo.

    Cobre metadata de nuvem (169.254.169.254, via link-local), loopback, RFC1918,
    unique-local, reservado, multicast e unspecified. Usado para barrar DNS rebinding:
    um host in-scope por nome que resolve para um desses nao deve alcanca-lo.
    """
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_multicast
        or ip.is_unspecified
    )


def resolve_host_ips(host: str, timeout: float = 2.0) -> list[str]:
    """Resolve ``host`` para IPs (A/AAAA). ``[]`` em falha. Usado contra rebinding."""
    import socket

    old = socket.getdefaulttimeout()
    socket.setdefaulttimeout(timeout)
    try:
        infos = socket.getaddrinfo(host, None)
    except OSError:
        return []
    finally:
        socket.setdefaulttimeout(old)
    out: list[str] = []
    seen: set[str] = set()
    for info in infos:
        ip = str(info[4][0])
        if ip not in seen:
            seen.add(ip)
            out.append(ip)
    return out


def _looks_like_path(command: str, start: int) -> bool:
    """Token precedido por separador de caminho (``/tmp/x.json``) não é host."""
    i = start - 1
    while i >= 0 and command[i] in " \t":
        i -= 1
    return i >= 0 and command[i] in PATH_PREFIXES


def _looks_like_code(command: str, end: int) -> bool:
    """Token seguido de ``(`` e uma chamada (``socket.socket(``, ``s.close()``) - e
    codigo, nao host. Da liberdade para os agentes escreverem scripts/exploits sem o
    gate confundir ``modulo.metodo`` com destino de rede."""
    return end < len(command) and command[end] == "("


def _is_hostname(token: str) -> bool:
    suffix = token.rsplit(".", 1)[-1].lower()
    if suffix in NON_HOST_SUFFIXES:
        return False
    if not _plausible_tld(suffix):
        return False  # token de codigo (json.tool, os.path.dirname) nao e host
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
        # Host construido com variavel de shell (ex.: http://10.129.247.123${p}): corta
        # no metachar e avalia o prefixo estatico (o IP in-scope); o resto, construido em
        # runtime, cai na fronteira de rede do sandbox (a heuristica nao o resolve).
        host = re.split(r"[$`{}]", host, maxsplit=1)[0]
        if host:
            # Host numerico (decimal/hex/octal) vira o IP canonico: fecha o bypass
            # de escopo por encoding (ex.: http://2852039166 = 169.254.169.254).
            canon = canonical_ip(host)
            # Host de URL sem ponto e que nao e IP (http://ATACANTE, http://FUZZ,
            # http://TARGET): placeholder/nome nao-qualificado, nao um destino real.
            # Fica a cargo da fronteira de rede do sandbox; o gate nao adivinha.
            if canon is None and "." not in host:
                continue
            found.append((match.start(), (canon or host).lower()))

    for match in IPV4_RE.finditer(command):
        if _looks_like_path(command, match.start()):
            continue
        found.append((match.start(), match.group(0)))

    for match in IPV6_RE.finditer(command):
        token = match.group(0)
        if not any(c in "0123456789abcdefABCDEF" for c in token):
            continue  # so ':'/'::' - separador em codigo, nao um IPv6 (evita FP)
        try:
            addr = ipaddress.ip_address(token)  # valida: so IPv6 real entra
        except ValueError:
            continue
        if addr.is_unspecified:
            continue  # '::' (unspecified): token de codigo, nao destino de rede
        found.append((match.start(), token.lower()))

    for match in HOSTNAME_RE.finditer(command):
        token = _normalize(match.group(0))
        if not _is_hostname(token):
            continue
        if _looks_like_path(command, match.start()):
            continue
        if _looks_like_code(command, match.end()):
            continue  # modulo.metodo( ... ) - codigo, nao host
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


def _is_public_web(host: str, resolved: list[str]) -> bool:
    """Destino PUBLICO, para o egress de OSINT do researcher.

    IP privado/metadata/loopback/reservado e hostname que resolve para eles NAO
    entram (anti-SSRF), mesmo com o egress de pesquisa liberado: o researcher
    pesquisa a web publica, nao pivota para a rede interna.
    """
    cip = canonical_ip(host)
    if cip is not None:
        return not _is_blocked_ip(cip)
    if resolved:
        return all(not _is_blocked_ip(ip) for ip in resolved)
    # Hostname publico que o portal nao resolve (ex.: sem DNS no host): OSINT ok; se
    # resolver para um IP bloqueado no sandbox, o anti-rebinding abaixo ainda barra.
    return _is_hostname(host)


def check_command(
    command: str,
    scope: Scope | None,
    allow_infra: bool = True,
    resolver: Callable[[str], list[str]] | None = None,
    allow_web: bool = False,
) -> GateVerdict:
    """Decide se ``command`` pode tocar a rede a partir do escopo.

    ``scope is None`` libera (configuração sem RoE, ex.: lab local) - quem exige
    RoE é ``runner._authorize``, não este gate.

    ``resolver`` (opcional): funcao host -> lista de IPs. Quando fornecida, um host
    in-scope POR NOME que resolve para um IP bloqueado (metadata, loopback, RFC1918,
    etc.) e que nao esta explicitamente no escopo e recusado - defesa contra DNS
    rebinding. Sem resolver, o comportamento e o de antes (so analise do argv).
    """
    if scope is None:
        return GateVerdict(allowed=True, reason="sem escopo carregado - gate inativo")

    targets = extract_targets(command)
    if not targets:
        return GateVerdict(allowed=True, reason="nenhum destino de rede no comando")

    offenders: list[str] = []
    auto_scoped: list[str] = []
    for host in targets:
        # out_of_scope tem precedencia ABSOLUTA: nega mesmo um host de infra.
        if scope.denies(host):
            offenders.append(host)
            continue
        if allow_infra and _is_infra(host):
            continue
        # Resolve uma vez (quando ha resolver e o host nao e IP cru): serve para o
        # alias automatico E para o anti-rebinding.
        resolved = resolver(host) if (resolver is not None and canonical_ip(host) is None) else []
        if not scope.allows(host):
            # Alias automatico em tempo real: o host resolve (no sandbox, onde o vhost
            # e reachable) para um IP in-scope -> autoriza o vhost na hora e memoriza.
            # Mesma maquina, outro nome; nenhum passo manual do operador.
            if any(scope.allows(ip) for ip in resolved):
                if scope.authorize_alias(host):
                    auto_scoped.append(host)
            elif allow_web and _is_public_web(host, resolved):
                pass  # OSINT do researcher: destino PUBLICO liberado (anti-SSRF abaixo)
            else:
                offenders.append(host)
                continue
        # Host in-scope por nome: guarda contra DNS rebinding para IP bloqueado.
        for ip in resolved:
            if _is_blocked_ip(ip) and not scope.allows(ip):
                offenders.append(f"{host} -> {ip}")
                break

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
            auto_scoped=auto_scoped,
        )
    return GateVerdict(
        allowed=True,
        reason="todos os destinos in-scope",
        targets=targets,
        auto_scoped=auto_scoped,
    )
