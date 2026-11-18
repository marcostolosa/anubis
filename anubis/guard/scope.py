"""Camada ⑥ — escopo e autorização (RoE).

Nenhum scan começa sem um escopo válido quando ``settings.require_authorization``.
O escopo define o denominador de cobertura; assets fora dele não são explorados.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import yaml


@dataclass
class Scope:
    """Regras de engajamento de um scan."""

    client: str
    in_scope: list[str] = field(default_factory=list)   # hosts/domínios/CIDRs permitidos
    out_of_scope: list[str] = field(default_factory=list)
    window: str | None = None                            # janela autorizada
    authorized_by: str | None = None                     # quem assinou a RoE

    @classmethod
    def load(cls, path: Path) -> "Scope":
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
        """TODO(fase 4): casar `target` contra in_scope/out_of_scope (host, CIDR, glob)."""
        raise NotImplementedError("Scope.allows — skeleton (fase 4).")
