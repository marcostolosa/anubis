"""Diff de findings entre o run anterior e o atual no mesmo alvo.

Responde "o que mudou desde o ultimo teste": quais findings sumiram (provavel
correcao), quais persistem e quais sao novos. O casamento usa a mesma assinatura
normalizada de titulo do dedupe (``report.dedupe.finding_signature``), entao
variacao mecanica de texto nao conta como "novo + corrigido" ao mesmo tempo.

Puro: nao le disco nem rede. A CLI imprime o resultado; o portal o expoe.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field

from anubis.graph.models import Finding
from anubis.report.dedupe import dedupe_findings, finding_signature


@dataclass(frozen=True)
class FindingsDiff:
    """Diferenca entre dois conjuntos de findings do mesmo alvo."""

    #: Estava no teste anterior e NAO aparece agora (provavelmente corrigido).
    fixed: list[Finding] = field(default_factory=list)
    #: Aparece nos dois testes (ainda aberto) - guarda o representante ATUAL.
    still_open: list[Finding] = field(default_factory=list)
    #: Novo neste teste (nao estava antes).
    new: list[Finding] = field(default_factory=list)

    @property
    def changed(self) -> bool:
        return bool(self.fixed or self.new)


def diff_findings(
    previous: Iterable[Finding], current: Iterable[Finding]
) -> FindingsDiff:
    """Compara ``previous`` x ``current`` por assinatura de titulo.

    Deduplica os dois lados antes (o mesmo achado reportado varias vezes num run
    vira um so), para o diff nao inflar.
    """
    prev_sig = {finding_signature(f): f for f in dedupe_findings(list(previous))}
    curr_sig = {finding_signature(f): f for f in dedupe_findings(list(current))}
    fixed = [f for sig, f in prev_sig.items() if sig not in curr_sig]
    still_open = [f for sig, f in curr_sig.items() if sig in prev_sig]
    new = [f for sig, f in curr_sig.items() if sig not in prev_sig]
    return FindingsDiff(fixed=fixed, still_open=still_open, new=new)


def render_diff(diff: FindingsDiff, *, when: str = "") -> str:
    """Bloco legivel do diff (CLI/portal). Resume contagens e lista cada grupo."""
    quando = f" (ultimo teste: {when})" if when else ""
    linhas = [
        f"Memoria do alvo{quando}: "
        f"{len(diff.fixed)} corrigido(s), {len(diff.still_open)} ainda aberto(s), "
        f"{len(diff.new)} novo(s)."
    ]
    if diff.fixed:
        linhas.append("\nCorrigidos desde o ultimo teste (nao reaparecem):")
        linhas.extend(f"  - [{f.severity.value}] {f.title}" for f in diff.fixed)
    if diff.still_open:
        linhas.append("\nAinda abertos (persistem):")
        linhas.extend(f"  - [{f.severity.value}] {f.title}" for f in diff.still_open)
    if diff.new:
        linhas.append("\nNovos neste teste:")
        linhas.extend(f"  - [{f.severity.value}] {f.title}" for f in diff.new)
    return "\n".join(linhas)
