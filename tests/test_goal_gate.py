"""Gate do criterio-duro do master: o objetivo so e 'atingido' com PROVA no grafo.

Cobre ``_objective_reached`` (precisa de um finding comprovado high/critical) e
``_run_progress`` (tamanho do grafo que alimenta o freio anti-loop).
"""

from __future__ import annotations

from types import SimpleNamespace

from anubis.core.runner import _objective_reached, _run_progress
from anubis.graph.models import Finding, Severity, VerificationStatus


def _store(findings: tuple[Finding, ...] = (), assets: int = 0, attempts: int = 0) -> object:
    return SimpleNamespace(
        graph=SimpleNamespace(
            findings={f.id: f for f in findings},
            assets={f"a{i}": object() for i in range(assets)},
            attempts=list(range(attempts)),
        )
    )


def test_objetivo_nao_atingido_sem_prova() -> None:
    assert _objective_reached(_store()) is False
    # verificado mas severidade BAIXA nao conta como objetivo atingido.
    low = Finding(
        id="F1", title="x", severity=Severity.LOW, poc="p", status=VerificationStatus.VERIFIED
    )
    assert _objective_reached(_store((low,))) is False
    # severidade ALTA mas NAO verificado (sem PoC) nao conta.
    hi = Finding(id="F2", title="x", severity=Severity.CRITICAL)
    assert _objective_reached(_store((hi,))) is False


def test_objetivo_atingido_com_finding_critico_verificado() -> None:
    f = Finding(
        id="F3",
        title="root",
        severity=Severity.CRITICAL,
        poc="id -> uid=0(root)",
        status=VerificationStatus.VERIFIED,
    )
    assert _objective_reached(_store((f,))) is True


def test_run_progress_conta_o_grafo() -> None:
    f = Finding(id="F4", title="x", severity=Severity.HIGH)
    assert _run_progress(_store((f,), assets=1, attempts=2)) == 4
