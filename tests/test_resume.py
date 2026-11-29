"""Testes de checkpoint/retomada (C-009): resume_run_id continua um run anterior."""

from __future__ import annotations

from pathlib import Path

from anubis.config.settings import Settings
from anubis.core.runner import ScanRequest, _open_store


def test_open_store_retoma_run_existente(tmp_path: Path) -> None:
    settings = Settings(runs_dir=tmp_path)

    # run inicial + um asset descoberto, persistido
    s1 = _open_store(settings, ScanRequest(target="http://alvo.local"))
    s1.add_asset("service", "alvo.local:80")
    s1.save()
    run_id = s1.graph.run_id

    # retomada: mesmo run_id, estado preservado, sem recomecar do zero
    s2 = _open_store(settings, ScanRequest(target="http://alvo.local", resume_run_id=run_id))
    assert s2.graph.run_id == run_id
    assert any(a.value == "alvo.local:80" for a in s2.graph.assets.values())
    # o alvo semeado nao duplica (add_asset deduplica)
    seeds = [a for a in s2.graph.assets.values() if a.value == "http://alvo.local"]
    assert len(seeds) == 1


def test_open_store_resume_inexistente_cria_novo(tmp_path: Path) -> None:
    settings = Settings(runs_dir=tmp_path)
    s = _open_store(settings, ScanRequest(target="http://x.local", resume_run_id="nao-existe-123"))
    assert s.graph.run_id != "nao-existe-123"  # fallback: run novo


def test_open_store_sem_resume_cria_novo(tmp_path: Path) -> None:
    settings = Settings(runs_dir=tmp_path)
    a = _open_store(settings, ScanRequest(target="http://x.local"))
    b = _open_store(settings, ScanRequest(target="http://x.local"))
    assert a.graph.run_id != b.graph.run_id  # cada scan novo tem run_id proprio
