"""Camada ⑥ — escopo e autorização (RoE).

Nenhum scan começa sem um escopo válido quando ``settings.require_authorization``.
O escopo define o denominador de cobertura; assets fora dele não são explorados.
"""

from __future__ import annotations

import fnmatch
import ipaddress
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

import yaml


def _target_host(target: str) -> str:
    """Extrai o host de um alvo (URL, host:port ou host/IP cru)."""
    text = target.strip()
    if "://" in text:
        host = urlparse(text).hostname
        if host:
            return host
    # host:port (sem esquema) — mas não quebrar um IPv6 cru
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
            pass  # não é CIDR — segue para glob

    # glob (ex.: *.example.com) contra o host e contra o alvo completo
    return fnmatch.fnmatch(host, pattern) or fnmatch.fnmatch(target, pattern)


@dataclass
class Scope:
    """Regras de engajamento de um scan."""

    client: str
    in_scope: list[str] = field(default_factory=list)   # hosts/domínios/CIDRs permitidos
    out_of_scope: list[str] = field(default_factory=list)
    window: str | None = None                            # janela autorizada
    authorized_by: str | None = None                     # quem assinou a RoE

    @classmethod
    def load(cls, path: Path) -> Scope:
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
        return cls(
            client=data.get("client", ""),
            in_scope=list(data.get("in_scope", [])),
            out_of_scope=list(data.get("out_of_scope", [])),
            window=data.get("window"),
            authorized_by=data.get("authorized_by"),
        )

    def is_valid(self) -> bool:
        """RoE mínima: cliente, pelo menos 1 alvo e assinatura de autorização."""
        return bool(self.client and self.in_scope and self.authorized_by)

    def allows(self, target: str) -> bool:
        """Casa ``target`` contra in_scope/out_of_scope (host, CIDR, glob).

        Regras: out_of_scope tem precedência (nega); depois precisa casar ao menos
        um padrão de in_scope. Alvos que não são rede (ex.: diretório/repo local)
        casam quando o padrão é igual ao próprio alvo.
        """
        if any(_matches(target, p) for p in self.out_of_scope):
            return False
        return any(_matches(target, p) for p in self.in_scope)
