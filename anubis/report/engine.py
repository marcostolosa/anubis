"""Camada ⑦ - motor de relatórios.

Consolida findings (com CVSS/OWASP e evidência vinculada) e exporta em vários
formatos. Integra SysReptor via template (ver INSTRUCTIONS 5.1).

Skeleton: export declarado; implementação na fase 5.
"""

from __future__ import annotations

from collections.abc import Iterable

from anubis.graph.models import Finding

EXPORT_FORMATS = ("sarif", "md", "json", "csv", "pdf", "sysreptor")


def export(findings: Iterable[Finding], fmt: str) -> bytes:
    """Exporta findings no formato pedido.

    TODO(fase 5):
      - sarif: SARIF 2.1.0
      - md/json/csv: serialização direta
      - pdf: reportlab
      - sysreptor: push via template configurado
    """
    if fmt not in EXPORT_FORMATS:
        raise ValueError(f"formato inválido: {fmt!r} (use um de {EXPORT_FORMATS})")
    raise NotImplementedError(f"export({fmt}) - skeleton (fase 5).")
