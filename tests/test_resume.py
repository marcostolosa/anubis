"""Retomada de engajamento: checkpoint consultavel (`recall`) e bloco de continuidade.

Ao continuar um run, o motor carrega o grafo anterior e injeta o CHECKPOINT do time
(raciocinio/findings/creds) no goal do master/planner e no contexto dos agentes, que o
releem com a tool `recall`. Sem retomada, cai no bloco de reteste normal.
"""

from __future__ import annotations

from anubis.core.runner import ScanRequest, _continuity_block
from anubis.tools.builtin.recall import recall
from anubis.tools.context import ToolContext, reset_context, set_context


def test_recall_devolve_checkpoint() -> None:
    ctx = ToolContext(prior_checkpoint="CHECKPOINT: SSH como aporter ja obtido.")
    token = set_context(ctx)
    try:
        assert "aporter" in recall()
    finally:
        reset_context(token)


def test_recall_sem_checkpoint() -> None:
    token = set_context(ToolContext())
    try:
        assert "engajamento novo" in recall()
    finally:
        reset_context(token)


def test_continuity_block_retomada() -> None:
    req = ScanRequest(
        target="10.0.0.1",
        resume_run_id="20261130-prev",
        prior_context="CHECKPOINT: root do container obtido; falta root.txt.",
    )
    block = _continuity_block(req)
    assert "CONTINUANDO ESTE ENGAJAMENTO" in block
    assert "nao reinicie o recon" in block.lower()
    assert "root.txt" in block


def test_continuity_block_reteste_sem_resume() -> None:
    req = ScanRequest(target="10.0.0.1", prior_context="Teste anterior: 2 findings.")
    block = _continuity_block(req)
    # Sem resume_run_id: framing de RETESTE, nao de continuacao.
    assert "CONTINUANDO ESTE ENGAJAMENTO" not in block
    assert "TESTE ANTERIOR" in block.upper()


def test_continuity_block_vazio() -> None:
    assert _continuity_block(ScanRequest(target="10.0.0.1")) == ""
