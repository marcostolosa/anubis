"""Core runner — loop agêntico e lifecycle de uma varredura.

Orquestra o fluxo da seção 3 do INSTRUCTIONS:
entrada → planner → agentes → sandbox → grafo → guard → relatório.

Skeleton: assinatura e etapas documentadas; implementação na fase 1/2.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path


@dataclass
class ScanRequest:
    """Parâmetros de um scan autorizado."""

    target: str
    scope_file: Path | None = None
    scan_mode: str = "balanced"  # quick | balanced | deep
    non_interactive: bool = False


def run_scan(request: ScanRequest) -> int:
    """Executa uma varredura e retorna um exit-code (0 = sem vuln).

    Etapas (a implementar):
      1. anubis.guard — carregar escopo/RoE; recusar se ausente/fora de escopo.
      2. anubis.sandbox — subir container efêmero Kali.
      3. anubis.agents — criar orchestrator + grafo de agentes (anubis.llm.gateway).
      4. loop: planner despacha intents → agentes executam tools → escrevem no grafo.
      5. anubis.proxy — capturar tráfego e vincular evidência aos findings.
      6. anubis.report — consolidar findings (CVSS/OWASP) e exportar.
    """
    raise NotImplementedError("run_scan — skeleton (fase 1/2).")
