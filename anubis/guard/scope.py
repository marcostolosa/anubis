"""Camada ⑥ - escopo e autorização (RoE).

Nenhum scan começa sem um escopo válido quando ``settings.require_authorization``.
O escopo define o denominador de cobertura; assets fora dele não são explorados.
"""

from __future__ import annotations

import fnmatch
import ipaddress
import re
import socket
from dataclasses import dataclass, field
from datetime import date, datetime, time
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlparse
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import yaml

WindowSpec = str | dict[str, str]


def _target_host(target: str) -> str:
    """Extrai o host de um alvo (URL, host:port ou host/IP cru)."""
    text = target.strip()
    if "://" in text:
        host = urlparse(text).hostname
        if host:
            return host
    # host:port (sem esquema) - mas não quebrar um IPv6 cru
    if ":" in text and text.count(":") == 1:
        text = text.split(":", 1)[0]
    return text


def _matches(target: str, pattern: str) -> bool:
    """Casa ``target`` contra um padrão de escopo: exato, glob, host ou CIDR."""
    pattern = pattern.strip()
    if not pattern:
        return False
    if target == pattern:
        return True

    host = _target_host(target)

    # CIDR / faixa de IP
    if "/" in pattern:
        try:
            net = ipaddress.ip_network(pattern, strict=False)
            return ipaddress.ip_address(host) in net
        except ValueError:
            pass  # não é CIDR - segue para glob

    # glob (ex.: *.example.com) contra o host e contra o alvo completo
    if fnmatch.fnmatch(host, pattern) or fnmatch.fnmatch(target, pattern):
        return True
    # Convencao de escopo: um wildcard "*.dominio" tambem cobre o apex "dominio"
    # (ex.: *.unclaimed.htb autoriza unclaimed.htb). Vale para o host e o alvo cru.
    if pattern.startswith("*."):
        apex = pattern[2:]
        if apex and (host == apex or target == apex):
            return True
    return False


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


#: Faixas corporativas RFC1918 - a rede interna que um pivot a partir de um host
#: in-scope costuma alcancar (a continuacao do kill chain). So estas sao elegiveis a
#: autorizacao por pivot; o resto do espaco "interno" (loopback, link-local/metadata
#: de nuvem, reservado, multicast, unspecified) NUNCA e autorizado por pivot.
_RFC1918 = tuple(
    ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
)


def _is_pivot_eligible(host: str) -> bool:
    """``True`` se ``host`` e um IP RFC1918 (rede interna corporativa) e NAO um IP
    perigoso (loopback, link-local/metadata de nuvem, reservado, multicast, unspecified).
    """
    try:
        ip = ipaddress.ip_address(_target_host(host).strip())
    except ValueError:
        return False
    if (
        ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_unspecified
        or ip.is_reserved
    ):
        return False
    return any(ip in net for net in _RFC1918)


@lru_cache(maxsize=1024)
def _resolve_ips(host: str) -> tuple[str, ...]:
    """IPs para os quais ``host`` resolve via DNS (vazio se nao resolver)."""
    try:
        infos = socket.getaddrinfo(host, None)
    except (OSError, UnicodeError):
        return ()
    return tuple({str(info[4][0]) for info in infos})


def _ip_in_patterns(ip: str, patterns: list[str]) -> bool:
    """``True`` se ``ip`` cai num padrao de IP/CIDR da lista (ignora globs/hosts)."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    for pattern in patterns:
        pattern = pattern.strip()
        if not pattern:
            continue
        try:
            if "/" in pattern:
                if addr in ipaddress.ip_network(pattern, strict=False):
                    return True
            elif addr == ipaddress.ip_address(pattern):
                return True
        except ValueError:
            continue  # pattern e host/glob, nao IP: ignora aqui
    return False


@dataclass
class Scope:
    """Regras de engajamento de um scan."""

    client: str
    in_scope: list[str] = field(default_factory=list)   # hosts/domínios/CIDRs permitidos
    out_of_scope: list[str] = field(default_factory=list)
    window: WindowSpec | None = None                     # janela autorizada
    timezone: str = "UTC"                                # IANA timezone da janela
    authorized_by: str | None = None                     # quem assinou a RoE
    #: Aliases autorizados EM RUNTIME: hostnames que o target gate confirmou
    #: resolverem (no sandbox) para um IP in-scope (ex.: vhost -> IP do alvo). Entram
    #: no escopo na hora, sem passo manual; nao vem da RoE nem sao persistidos.
    aliases: set[str] = field(default_factory=set)
    #: Expansao de escopo por PIVOT (RoE): quando ``True``, um IP interno RFC1918
    #: alcancado DENTRO do engajamento (cadeia de ataque a partir de um host in-scope)
    #: e autorizado em runtime via ``authorize_pivot`` - a maquina ligada ao alvo entra
    #: no escopo como parte do kill chain, sem o operador registrar cada host. Nunca
    #: cobre loopback/link-local/metadata de nuvem (floor anti-SSRF); ``out_of_scope``
    #: mantem precedencia absoluta.
    expand_on_pivot: bool = True
    #: IPs internos autorizados em runtime por pivot (nao vem da RoE, nao persistidos).
    pivot_nets: set[str] = field(default_factory=set)

    @classmethod
    def load(cls, path: Path) -> Scope:
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
        window = data.get("window")
        window_timezone = window.get("timezone") if isinstance(window, dict) else None
        return cls(
            client=data.get("client", ""),
            in_scope=list(data.get("in_scope", [])),
            out_of_scope=list(data.get("out_of_scope", [])),
            window=window,
            timezone=str(data.get("timezone") or window_timezone or "UTC"),
            authorized_by=data.get("authorized_by"),
            expand_on_pivot=bool(data.get("expand_on_pivot", True)),
        )

    def is_valid(self) -> bool:
        """RoE mínima: identidade, alvo e assinatura de autorização.

        A janela é opcional: ausência de janela significa que o cliente não
        restringiu datas para o teste (autorizado em qualquer momento).
        """
        return bool(self.client and self.in_scope and self.authorized_by)

    def window_status(self, now: datetime | None = None) -> tuple[bool, str]:
        """Valida a janela e informa se ``now`` está autorizado.

        Formatos aceitos:

        - ``YYYY-MM-DD..YYYY-MM-DD`` (datas inclusivas);
        - ``HH:MM-HH:MM`` (janela diária, inclusive cruzando meia-noite);
        - mapping ``{start: <ISO-8601>, end: <ISO-8601>, timezone: <IANA>}``.
        """
        if not self.window:
            return True, "sem janela definida: autorizado sem restrição de data"
        try:
            zone = ZoneInfo(self.timezone)
        except ZoneInfoNotFoundError:
            return False, f"timezone inválido na RoE: {self.timezone!r}"

        current = now or datetime.now(zone)
        current = (
            current.replace(tzinfo=zone)
            if current.tzinfo is None
            else current.astimezone(zone)
        )

        if isinstance(self.window, dict):
            return _structured_window_status(self.window, current, zone)
        return _text_window_status(str(self.window).strip(), current)

    def is_active(self, now: datetime | None = None) -> bool:
        """Retorna ``True`` somente dentro de uma janela válida da RoE."""
        return self.window_status(now)[0]

    def denies(self, target: str) -> bool:
        """``True`` se ``target`` casa explicitamente um padrão de ``out_of_scope``."""
        return any(_matches(target, p) for p in self.out_of_scope)

    def authorize_alias(self, host: str) -> bool:
        """Autoriza em runtime um hostname confirmado como alias de um IP in-scope.

        Chamado pelo target gate quando um host resolve (no sandbox) para um IP/CIDR
        in-scope: o vhost entra no escopo na hora, sem passo manual do operador. Nao
        autoriza o que o ``out_of_scope`` nega. Devolve ``True`` se foi adicionado
        agora (novo alias), ``False`` se ja estava autorizado ou e negado.
        """
        h = _target_host(host).strip().lower()
        if not h or self.denies(h) or h in self.aliases:
            return False
        if any(_matches(h, p) for p in self.in_scope):
            return False  # ja in-scope por padrao estatico: nao precisa de alias
        self.aliases.add(h)
        return True

    def authorize_pivot(self, host: str) -> bool:
        """Autoriza em runtime um IP interno RFC1918 alcancado como PIVOT do kill chain.

        So quando ``expand_on_pivot`` esta ligado na RoE: a maquina interna ligada ao
        alvo (alcancavel a partir de um host in-scope) entra no escopo na hora, sem o
        operador registrar cada host. NUNCA autoriza loopback, link-local/metadata de
        nuvem, reservado ou multicast (floor anti-SSRF), nem o que ``out_of_scope`` nega.
        Devolve ``True`` se adicionou agora, ``False`` se desligado/inelegivel/ja coberto.
        """
        if not self.expand_on_pivot:
            return False
        ip = _target_host(host).strip()
        if not ip or not _is_pivot_eligible(ip) or self.denies(ip):
            return False
        if ip in self.pivot_nets or any(_matches(ip, p) for p in self.in_scope):
            return False
        self.pivot_nets.add(ip)
        return True

    def allows(self, target: str) -> bool:
        """Casa ``target`` contra in_scope/out_of_scope (host, CIDR, glob).

        Regras: out_of_scope tem precedência (nega); depois precisa casar ao menos
        um padrão de in_scope. Alvos que não são rede (ex.: diretório/repo local)
        casam quando o padrão é igual ao próprio alvo.
        """
        if self.denies(target):
            return False
        if any(_matches(target, p) for p in self.in_scope):
            return True
        if self.pivot_nets and _ip_in_patterns(_target_host(target), list(self.pivot_nets)):
            return True  # IP interno autorizado em runtime como pivot do kill chain
        host0 = _target_host(target).strip().lower()
        if host0 and host0 in self.aliases:
            return True  # vhost autorizado em runtime (resolveu para um IP in-scope)
        # Um hostname que RESOLVE (DNS) para um IP in-scope entra no escopo: mesma
        # maquina, outro nome (ex.: alvo 10.129.247.123 + vhost que resolve para esse
        # IP -> autorizado). So vale para hostname (nao IP) e se ha IPs/CIDRs no escopo;
        # out_of_scope ja foi checado acima e tem precedencia.
        host = _target_host(target)
        has_ip_scope = any(("/" in p) or _is_ip(p.strip()) for p in self.in_scope)
        if host and not _is_ip(host) and has_ip_scope:
            return any(_ip_in_patterns(ip, self.in_scope) for ip in _resolve_ips(host))
        return False


def _structured_window_status(
    window: dict[str, str], current: datetime, zone: ZoneInfo
) -> tuple[bool, str]:
    start_raw = str(window.get("start") or "").strip()
    end_raw = str(window.get("end") or "").strip()
    if not start_raw or not end_raw:
        return False, "janela estruturada exige start e end"
    try:
        start = _parse_boundary(start_raw, zone, end=False)
        end = _parse_boundary(end_raw, zone, end=True)
    except ValueError as exc:
        return False, f"janela ISO-8601 inválida: {exc}"
    if end < start:
        return False, "janela inválida: end anterior a start"
    if current < start:
        return False, f"janela ainda não iniciou ({start.isoformat()})"
    if current > end:
        return False, f"janela expirou ({end.isoformat()})"
    return True, f"janela ativa até {end.isoformat()}"


def _parse_boundary(value: str, zone: ZoneInfo, *, end: bool) -> datetime:
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
        parsed_date = date.fromisoformat(value)
        boundary = time.max if end else time.min
        return datetime.combine(parsed_date, boundary, tzinfo=zone)
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return parsed.replace(tzinfo=zone) if parsed.tzinfo is None else parsed.astimezone(zone)


def _text_window_status(window: str, current: datetime) -> tuple[bool, str]:
    if ".." in window:
        start_raw, end_raw = (part.strip() for part in window.split("..", 1))
        try:
            start_date = date.fromisoformat(start_raw)
            end_date = date.fromisoformat(end_raw)
        except ValueError:
            return False, "janela de datas inválida; use YYYY-MM-DD..YYYY-MM-DD"
        if end_date < start_date:
            return False, "janela inválida: data final anterior à inicial"
        if start_date <= current.date() <= end_date:
            return True, f"janela ativa até {end_date.isoformat()}"
        return False, (
            f"fora da janela de datas {start_date.isoformat()}..{end_date.isoformat()}"
        )

    match = re.fullmatch(r"(\d{2}:\d{2})-(\d{2}:\d{2})", window)
    if match:
        try:
            start_time = time.fromisoformat(match.group(1))
            end_time = time.fromisoformat(match.group(2))
        except ValueError:
            return False, "janela diária inválida; use HH:MM-HH:MM"
        current_time = current.timetz().replace(tzinfo=None)
        active = (
            start_time <= current_time <= end_time
            if start_time <= end_time
            else current_time >= start_time or current_time <= end_time
        )
        return (
            (True, f"janela diária ativa ({window}, {current.tzinfo})")
            if active
            else (False, f"fora da janela diária {window} ({current.tzinfo})")
        )

    return False, "formato de janela inválido"
