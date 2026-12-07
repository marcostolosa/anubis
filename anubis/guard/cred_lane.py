"""Camada ⑥ - raia de credencial (chave de brute/spray) + registro de posse.

A auditoria dos scans achou dois brute-force iguais rodando em paralelo na MESMA
raia SSH (esgota o recurso e arrisca lockout da conta). A skill ``penetration-
testing`` ja manda reivindicar a raia no mural antes de brutar, mas isso e uma
regra de prompt; aqui esta o lock REAL que impede duas tentativas concorrentes no
mesmo ``servico@host`` mesmo que dois workers sejam spawnados.

Este modulo tem duas partes puras/determinísticas:

- :func:`lane_key` - deriva ``servico@host`` do comando quando ele e brute/spray;
  ``None`` quando nao e brute ou nao da pra identificar o alvo (fail-open).
- :class:`CredentialLaneRegistry` - posse exclusiva de raia entre threads. O tool
  ``shell`` reivindica antes de rodar e libera ao terminar; se outro worker ja
  tem a raia, o comando e recusado (nao enfileirado - evita segurar recurso).
"""

from __future__ import annotations

import re
import shlex
import threading

#: Ferramentas de brute/spray de login de rede (ataque ONLINE contra um servico).
#: hashcat/john sao OFFLINE (nao batem no alvo) e ficam de fora de proposito.
_BRUTE_TOOLS: frozenset[str] = frozenset(
    {"hydra", "medusa", "ncrack", "patator", "kerbrute"}
)
#: nxc/crackmapexec enumeram com credencial unica (nao e brute); so viram raia
#: quando ha sinal de spray/wordlist.
_NXC_TOOLS: frozenset[str] = frozenset({"nxc", "crackmapexec", "cme"})
_SPRAY_SIGNAL = re.compile(r"\.txt|\.lst|wordlist|rockyou|--spray|--continue-on-success", re.I)

#: Servicos conhecidos (hydra/medusa module names e protocolos nxc).
_SERVICES: frozenset[str] = frozenset(
    {
        "ssh", "ftp", "ftps", "smb", "smb2", "rdp", "winrm", "mssql", "mysql",
        "postgres", "postgresql", "ldap", "ldaps", "vnc", "telnet", "rlogin",
        "rsh", "pop3", "pop3s", "imap", "imaps", "smtp", "smtps", "http", "https",
        "http-get", "http-post", "http-form", "http-post-form", "http-get-form",
        "https-post-form", "redis", "mongodb", "snmp", "oracle", "sip", "svn",
        "afp", "ncp", "cvs", "xmpp", "nntp", "kerberos", "wmi",
    }
)
_IPV4 = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
_HOSTNAME = re.compile(r"^(?=.{1,253}$)(?:[a-zA-Z0-9_-]+\.)+[a-zA-Z][a-zA-Z0-9-]*$")
#: Extensoes de arquivo que o hostname regex casaria por engano (ex.: rockyou.txt,
#: users.lst, config.json) - sao wordlists/args, nunca o host do alvo.
_FILE_EXT: frozenset[str] = frozenset(
    {
        "txt", "lst", "log", "conf", "cfg", "ini", "json", "csv", "xml", "html",
        "htm", "php", "py", "sh", "pcap", "db", "yaml", "yml", "out", "tmp", "bak",
    }
)


def _clean_target(token: str) -> str:
    """Tira ``servico://``, usuario@, ``:porta`` e path, devolvendo so o host."""
    t = token
    if "://" in t:
        t = t.split("://", 1)[1]
    if "@" in t:
        t = t.rsplit("@", 1)[1]
    t = t.split("/", 1)[0]
    # porta: tira o :NNN final (mas nao quebra IPv6 - fora de escopo aqui)
    t = re.sub(r":\d+$", "", t)
    return t


def _looks_like_host(token: str) -> bool:
    if _IPV4.match(token):
        return True
    if not _HOSTNAME.match(token):
        return False
    ext = token.rsplit(".", 1)[-1].lower()
    return ext not in _FILE_EXT  # rockyou.txt/users.lst nao sao host


def _service_from_token(token: str) -> str | None:
    """Extrai o servico de um token: ``ssh``, ``ssh://..`` ou modulo ``ssh_login``."""
    raw = token
    if "://" in raw:
        raw = raw.split("://", 1)[0]
    raw = raw.lower()
    if raw in _SERVICES:
        return raw
    # patator: modulo ``ssh_login``, ``smb_login`` etc.
    base = raw.split("_", 1)[0]
    if raw.endswith("_login") and base in _SERVICES:
        return base
    return None


def lane_key(command: str) -> str | None:
    """Deriva ``servico@host`` quando ``command`` e brute/spray; senao ``None``."""
    try:
        tokens = shlex.split(command)
    except ValueError:
        tokens = command.split()
    if not tokens:
        return None
    name = tokens[0].rsplit("/", 1)[-1]
    rest = tokens[1:]

    is_brute = name in _BRUTE_TOOLS
    if not is_brute and name in _NXC_TOOLS:
        is_brute = bool(_SPRAY_SIGNAL.search(command))
    if not is_brute:
        return None

    service: str | None = None
    host: str | None = None

    # nxc/cme: o protocolo e o 1o argumento posicional (ex.: ``nxc smb <host>``).
    if name in _NXC_TOOLS and rest:
        proto = rest[0].lower()
        if proto in _SERVICES:
            service = proto

    prev = ""
    for tok in rest:
        # medusa: ``-h host`` / ``-M servico``; hydra: ``-s porta`` (ignorado).
        if prev == "-h" or prev.startswith("host="):
            pass  # tratado abaixo via _looks_like_host
        if prev == "-M" and service is None:
            svc = _service_from_token(tok)
            if svc:
                service = svc
        if tok.startswith("host=") and host is None:  # patator
            cand = _clean_target(tok.split("=", 1)[1])
            if _looks_like_host(cand):
                host = cand
        if service is None:
            svc = _service_from_token(tok)
            if svc:
                service = svc
        if host is None and not tok.startswith("-") and "=" not in tok:
            cand = _clean_target(tok)
            if _looks_like_host(cand):
                host = cand
        prev = tok

    if host is None:
        return None  # sem alvo identificavel: nao trava (fail-open)
    return f"{service or '?'}@{host}".lower()


class CredentialLaneRegistry:
    """Posse exclusiva de raia de credencial entre threads (workers concorrentes)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._owners: dict[str, str] = {}

    def try_acquire(self, lane: str, owner: str) -> str | None:
        """Reivindica ``lane`` para ``owner``. Devolve ``None`` se conseguiu, ou o
        nome do dono atual se a raia ja esta tomada por OUTRO. Reivindicar a propria
        raia de novo e idempotente (devolve ``None``)."""
        with self._lock:
            current = self._owners.get(lane)
            if current is not None and current != owner:
                return current
            self._owners[lane] = owner
            return None

    def release(self, lane: str, owner: str) -> None:
        """Libera ``lane`` se pertence a ``owner`` (no-op caso contrario)."""
        with self._lock:
            if self._owners.get(lane) == owner:
                del self._owners[lane]

    def owner_of(self, lane: str) -> str | None:
        with self._lock:
            return self._owners.get(lane)
