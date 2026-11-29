"""Portal do Consultor - interface web pela qual os consultores operam o 4NUB15.

Camada de interface (open-core) sobre o motor existente: autentica consultores,
guarda engajamentos com a RoE (``anubis.guard.scope.Scope``), dispara scans em
background via ``anubis.core.runner.execute_scan`` (sempre com RoE valida, nunca
contornando o guard), acompanha o Graph of Agents ao vivo a partir do dual-graph
(``anubis.graph.store``) e exporta relatorios (``anubis.report.engine.export``).

O backend FastAPI serve a API e o build estatico do frontend React.
"""

from __future__ import annotations

from anubis.portal.app import create_app

__all__ = ["create_app"]
