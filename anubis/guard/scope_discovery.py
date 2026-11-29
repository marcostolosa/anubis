"""Descoberta automatica de hostnames a partir de um IP in-scope.

Quando o alvo e um IP, os nomes DNS associados a ele devem entrar no escopo
sozinhos: o reverse DNS (PTR) e, principalmente, os nomes do **certificado TLS**
(SubjectAltName + CN) servido naquele IP. Isso roda DENTRO do sandbox (onde o IP
e reachable e a resolucao e a real) e adiciona cada nome via ``Scope.authorize_alias``
em tempo real, sem passo manual do operador.

Best-effort: qualquer falha (porta fechada, sem openssl, timeout) e silenciosa e
nunca derruba o scan.
"""

from __future__ import annotations

import ipaddress
import re
import shlex
import threading
from typing import TYPE_CHECKING, Any, Protocol

if TYPE_CHECKING:
    from anubis.core.events import EventSink
    from anubis.guard.scope import Scope

#: Portas TLS comuns sondadas para extrair os nomes do certificado.
_TLS_PORTS: tuple[int, ...] = (443, 8443)


class _Execable(Protocol):
    def exec(self, command: str, timeout: int = ...) -> Any: ...


def _clean_name(name: str) -> str | None:
    """Normaliza um nome de cert/PTR; descarta IP, curinga puro e lixo."""
    n = name.strip().strip('"').strip().rstrip(".").lower()
    if n.startswith("*."):
        n = n[2:]  # curinga -> apex (ex.: *.corp.htb -> corp.htb)
    if not n or "." not in n:
        return None
    try:
        ipaddress.ip_address(n)
        return None  # e um IP, nao um hostname
    except ValueError:
        pass
    if not re.fullmatch(r"[a-z0-9]([a-z0-9.-]*[a-z0-9])?", n):
        return None
    return n


def names_from_cert_text(text: str) -> set[str]:
    """Extrai hostnames do dump ``openssl x509 -text`` (SubjectAltName + CN)."""
    out: set[str] = set()
    for m in re.finditer(r"DNS:([^,\s]+)", text):
        n = _clean_name(m.group(1))
        if n:
            out.add(n)
    for m in re.finditer(r"CN\s*=\s*([^,\n/]+)", text):
        n = _clean_name(m.group(1))
        if n:
            out.add(n)
    return out


def names_from_ptr(text: str) -> set[str]:
    """Extrai hostnames de ``getent hosts <ip>`` (campos apos o IP)."""
    out: set[str] = set()
    for line in text.splitlines():
        for tok in line.split()[1:]:
            n = _clean_name(tok)
            if n:
                out.add(n)
    return out


def discover_hostnames(sandbox: _Execable, ip: str, timeout: int = 8) -> list[str]:
    """Descobre hostnames associados a ``ip``: PTR + SAN/CN do cert TLS (no sandbox)."""
    names: set[str] = set()
    q = shlex.quote(ip)
    try:
        ptr = sandbox.exec(f"getent hosts {q}", timeout=timeout)
        names |= names_from_ptr(ptr.stdout)
    except Exception:  # noqa: BLE001,S110 - best-effort, nunca derruba o scan
        pass
    for port in _TLS_PORTS:
        cmd = (
            f"echo | openssl s_client -connect {q}:{port} -servername {q} 2>/dev/null "
            "| openssl x509 -noout -text 2>/dev/null"
        )
        try:
            res = sandbox.exec(cmd, timeout=timeout)
        except Exception:  # noqa: BLE001,S112 - best-effort, nunca derruba o scan
            continue
        if res.stdout.strip():
            names |= names_from_cert_text(res.stdout)
    return sorted(names)


def _target_ip(target: str) -> str | None:
    """IP do alvo (de URL/host:port/IP cru), ou ``None`` se o alvo nao for um IP."""
    from anubis.guard.scope import _target_host

    host = _target_host(target)
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        return None


def expand_scope_async(
    sandbox: _Execable,
    scope: Scope,
    target: str,
    events: EventSink | None = None,
) -> threading.Thread | None:
    """Em background: se o alvo e um IP, descobre seus hostnames e os poe no escopo.

    Nao bloqueia o inicio do scan. Autoriza cada nome novo via ``authorize_alias`` e,
    se ``events``, avisa no console quais vhosts foram adicionados. Devolve a thread
    (ou ``None`` se o alvo nao for um IP).
    """
    ip = _target_ip(target)
    if ip is None:
        return None

    def _run() -> None:
        added: list[str] = []
        for name in discover_hostnames(sandbox, ip):
            if scope.authorize_alias(name):
                added.append(name)
        if added and events is not None:
            import json

            note = (
                "Escopo (auto): nomes DNS do alvo "
                f"{ip} (certificado TLS / reverse) adicionados ao escopo: "
                + ", ".join(added)
            )
            events.emit("tool_call", tool="notes", agent="system", args=json.dumps({"note": note}))

    thread = threading.Thread(target=_run, name="anubis-scope-discovery", daemon=True)
    thread.start()
    return thread
