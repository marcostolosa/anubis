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
import os
import re
from collections.abc import Callable
from dataclasses import dataclass, field

from anubis.guard.scope import Scope


def _strict_scope_enabled() -> bool:
    """Modo ESTRITO do gate de escopo (default: PERMISSIVO).

    No permissivo, o gate so barra o que e de fato perigoso/proibido: destino em
    ``out_of_scope`` e IP interno fora do escopo (anti-SSRF). Destino publico/externo
    desconhecido passa - o alvo autorizado e o(s) IP(s) in-scope e a fronteira de rede
    do sandbox e o controle real; o gate e best-effort. Ligue o modo estrito com
    ``ANUBIS_STRICT_SCOPE=1`` para exigir que todo destino case ``in_scope``.
    """
    val = os.environ.get("ANUBIS_STRICT_SCOPE", "").strip().lower()
    return val in {"1", "true", "yes", "on"}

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
        # Tambem corta em backslash e espaco: `printf "http://10.129.247.123\n"`
        # colava o `\n` (escape literal) no IP, quebrando canonical_ip e fazendo o
        # PROPRIO alvo in-scope cair como "fora do escopo".
        host = re.split(r"[$`{}\\\s]", host, maxsplit=1)[0]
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


#: Deteccao de escrita no hosts file (/etc/hosts no Linux do sandbox). Aliasar um
#: nome para um IP que JA esta no escopo e roteamento de vhost legitimo - nao amplia
#: o alcance de rede (o IP de destino segue in-scope), so da um nome a ele.
_HOSTS_FILE_RE = re.compile(r"(?:/etc/hosts\b)|(?:\bhosts\b\s*$)")
#: Linha de hosts file: "<IPv4>  host1 host2 ..." (um ou mais nomes apos o IP).
_HOSTS_LINE_RE = re.compile(
    r"(\d{1,3}(?:\.\d{1,3}){3})((?:[ \t]+[a-z0-9][a-z0-9.\-]*)+)", re.IGNORECASE
)


def _etc_hosts_aliases(command: str, scope: Scope) -> set[str]:
    """Hostnames que o comando mapeia, no /etc/hosts, para um IP IN-SCOPE.

    Quando o agente faz ``echo "10.129.247.123 api.alvo.htb" >> /etc/hosts`` ele
    esta roteando um vhost para o alvo autorizado. O vhost ainda nao resolve (e o
    que o comando esta criando), entao o alias automatico por DNS nao cobre este
    caso - aqui o reconhecemos pela forma e autorizamos o nome. So dispara se o IP
    da linha ja estiver no escopo; mapear para um IP fora do escopo nao e liberado.
    """
    if not _HOSTS_FILE_RE.search(command):
        return set()
    aliases: set[str] = set()
    for m in _HOSTS_LINE_RE.finditer(command):
        if not scope.allows(m.group(1)):
            continue  # so autoriza nomes mapeados para um IP ja in-scope
        for tok in m.group(2).split():
            name = _normalize(tok)
            if _is_hostname(name):
                aliases.add(name.lower())
    return aliases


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
    strict: bool | None = None,
) -> GateVerdict:
    """Decide se ``command`` pode tocar a rede a partir do escopo.

    ``scope is None`` libera (configuração sem RoE, ex.: lab local) - quem exige
    RoE é ``runner._authorize``, não este gate.

    Por padrao o gate e PERMISSIVO (ver :func:`_strict_scope_enabled`): barra apenas
    ``out_of_scope`` explicito e IP interno fora do escopo (anti-SSRF); destino
    publico/externo desconhecido passa. ``strict=True`` (ou ``ANUBIS_STRICT_SCOPE=1``)
    restaura a exigencia de que todo destino case ``in_scope``. ``strict`` sobrescreve
    o env (usado nos testes).

    ``resolver`` (opcional): funcao host -> lista de IPs. Quando fornecida, um host
    POR NOME que resolve para um IP bloqueado (metadata, loopback, RFC1918, etc.) e
    que nao esta no escopo e recusado - defesa contra DNS rebinding. Um host que
    resolve para um IP in-scope e autorizado como alias (vhost do alvo).
    """
    if scope is None:
        return GateVerdict(allowed=True, reason="sem escopo carregado - gate inativo")

    targets = extract_targets(command)
    if not targets:
        return GateVerdict(allowed=True, reason="nenhum destino de rede no comando")

    # Roteamento de vhost para o ALVO IN-SCOPE. O escopo e definido pelo IP; os
    # vhosts sao DESCOBERTOS a partir dele (Location header, cert, brute de vhost) e
    # pertencem ao mesmo alvo. O agente os alcanca roteando o nome para o IP in-scope:
    #   curl --resolve api.alvo.htb:80:10.129.247.123 http://api.alvo.htb/
    #   curl -H "Host: api.alvo.htb" http://10.129.247.123/
    #   echo "10.129.247.123 api.alvo.htb" >> /etc/hosts
    # Em todos, o IP in-scope esta no proprio comando (ou a linha do /etc/hosts mapeia
    # para ele). Nesses casos o nome e alias do alvo autorizado - entra no escopo na
    # hora. O destino de rede real segue sendo o IP in-scope; nao amplia alcance.
    hosts_aliases = _etc_hosts_aliases(command, scope)
    cmd_has_inscope_ip = any(
        canonical_ip(t) is not None and scope.allows(t) for t in targets
    )

    strict = _strict_scope_enabled() if strict is None else strict
    offenders: list[str] = []
    auto_scoped: list[str] = []
    for host in targets:
        cip = canonical_ip(host)
        # 1) out_of_scope: precedencia ABSOLUTA, nega SEMPRE (ate no permissivo).
        if scope.denies(host):
            offenders.append(host)
            continue
        # 2) infra de toolchain (github/pypi/npm/NVD..., loopback): instalar ferramenta
        #    != atacar. Vem antes do anti-SSRF (loopback de infra e intencional).
        if allow_infra and _is_infra(host):
            continue
        # 3) IP cru ja in-scope: autorizado e imune a rebinding (nao resolve nome).
        if cip is not None and scope.allows(host):
            continue
        resolved = resolver(host) if (resolver is not None and cip is None) else []
        # 4) anti-SSRF / DNS rebinding (NUNCA afrouxa): IP interno (metadata de nuvem,
        #    RFC1918, loopback, link-local, reservado) fora do escopo -> nega. Roda ANTES
        #    de qualquer aceite - inclusive para um host in-scope POR NOME (ex.: casa um
        #    glob *.alvo) que RESOLVE para a rede interna: isso e rebinding, nao alvo.
        if cip is not None and _is_blocked_ip(cip) and not scope.allows(cip):
            # Expansao por pivot (RoE expand_on_pivot): um IP interno RFC1918 que um
            # agente de ATAQUE (nao o researcher de OSINT, allow_web) mira DIRETO entra
            # no escopo como parte do kill chain. Loopback/link-local/metadata de nuvem e
            # reservado NUNCA sao autorizados por pivot (authorize_pivot recusa); rebinding
            # por NOME (IP resolvido, bloco abaixo) tambem nao. out_of_scope ja foi negado.
            if allow_web or not scope.authorize_pivot(cip):
                offenders.append(host)
            continue
        blocked = next((ip for ip in resolved if _is_blocked_ip(ip) and not scope.allows(ip)), None)
        if blocked is not None:
            # Rebinding por NOME: um host que resolve para IP interno fora do escopo e um
            # ataque ao scanner, NAO um pivot deliberado. Segue negado mesmo com
            # expand_on_pivot (o pivot vale so para IP interno cru, no bloco acima).
            offenders.append(f"{host} -> {blocked}")
            continue
        # 5) in-scope por nome (padrao estatico/alias) OU vhost do alvo: resolve p/ IP
        #    in-scope, mapeado no /etc/hosts p/ IP in-scope, ou usado no mesmo comando que
        #    o IP in-scope (--resolve, Host:). O destino de rede real segue sendo o IP
        #    autorizado; so se da um nome a ele. Autoriza o alias quando for novo.
        is_name = cip is None
        if (
            scope.allows(host)
            or any(scope.allows(ip) for ip in resolved)
            or (is_name and host in hosts_aliases)
            or (is_name and cmd_has_inscope_ip)
        ):
            if not scope.allows(host) and scope.authorize_alias(host):
                auto_scoped.append(host)
            continue
        # 6) destino publico/externo desconhecido.
        if not strict:
            continue  # PERMISSIVO (default): nao barra; sandbox egress e o controle real.
        if allow_web and _is_public_web(host, resolved):
            continue  # estrito: so o egress de OSINT do researcher passa.
        offenders.append(host)

    if offenders:
        return GateVerdict(
            allowed=False,
            reason=(
                "destino bloqueado pelo guard.scope: "
                + ", ".join(sorted(offenders))
                + " (out_of_scope explicito ou IP interno fora do escopo/anti-SSRF)"
            ),
            offenders=sorted(offenders),
            targets=targets,
            auto_scoped=auto_scoped,
        )
    return GateVerdict(
        allowed=True,
        reason="destinos liberados (in-scope, vhost do alvo ou permissivo)",
        targets=targets,
        auto_scoped=auto_scoped,
    )
