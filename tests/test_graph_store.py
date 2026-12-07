"""Testes do dual-graph store (persistência e consulta) - fase 2."""

from __future__ import annotations

from pathlib import Path

from anubis.graph.models import AssetKind, AttemptOutcome, Finding, Severity, TarefaStatus
from anubis.graph.store import DualGraph, GraphStore


def test_add_asset_dedupe_por_kind_e_value(tmp_path: Path) -> None:
    store = GraphStore.create(tmp_path, "run1", target="http://alvo")
    a1 = store.add_asset(AssetKind.HOST, "10.0.0.1")
    a2 = store.add_asset("host", "10.0.0.1", attributes={"os": "linux"})
    assert a1.id == a2.id  # mesma (kind, value) ⇒ mesmo asset
    assert store.graph.assets[a1.id].attributes["os"] == "linux"
    assert len(store.graph.assets) == 1


def test_edges_e_tarefas_e_attempts(tmp_path: Path) -> None:
    store = GraphStore.create(tmp_path, "run2")
    host = store.add_asset(AssetKind.HOST, "10.0.0.1")
    svc = store.add_asset(AssetKind.SERVICE, "10.0.0.1:80")
    store.add_edge(host.id, svc.id, "has_service")
    store.add_edge(host.id, svc.id, "has_service")  # dedupe
    assert len(store.graph.edges) == 1

    tarefa = store.add_tarefa("recon", "enumerar portas", target="10.0.0.1")
    assert store.graph.tarefas[tarefa.id].status is TarefaStatus.PENDING
    store.update_tarefa(tarefa.id, status=TarefaStatus.DONE, agent="recon-1")
    assert store.graph.tarefas[tarefa.id].status is TarefaStatus.DONE
    assert store.graph.tarefas[tarefa.id].agent == "recon-1"

    attempt = store.record_attempt(
        agent="recon-1",
        tarefa_id=tarefa.id,
        summary="80/tcp aberto",
        outcome="success",
        asset_ids=[svc.id],
    )
    assert attempt.outcome is AttemptOutcome.SUCCESS
    assert store.graph.attempts[0].tarefa_id == tarefa.id


def test_update_tarefa_inexistente_devolve_none(tmp_path: Path) -> None:
    store = GraphStore.create(tmp_path, "run3")
    assert store.update_tarefa("nao-existe", status=TarefaStatus.DONE) is None


def test_coverage_ledger(tmp_path: Path) -> None:
    store = GraphStore.create(tmp_path, "run4")
    store.mark_coverage("recon:http://alvo", category="recon", covered=False)
    store.mark_coverage("exploit:http://alvo", category="exploit", covered=True)
    summ = store.coverage_summary()
    assert summ == {"covered": 1, "pending": 1, "total": 2}
    # re-marcar fecha a cobertura pendente
    store.mark_coverage("recon:http://alvo", covered=True)
    assert store.coverage_summary()["covered"] == 2


def test_save_e_load_roundtrip(tmp_path: Path) -> None:
    store = GraphStore.create(tmp_path, "run5", goal="g", target="http://alvo")
    store.add_asset(AssetKind.ENDPOINT, "http://alvo/login")
    tarefa = store.add_tarefa("exploit", "testar login")
    store.record_attempt(agent="exploit-1", tarefa_id=tarefa.id, summary="poc", outcome="success")
    store.add_finding(
        Finding(id="F-1", title="SQLi", severity=Severity.HIGH, owasp="A03:2021")
    )
    store.mark_coverage("exploit:login", category="exploit", covered=True)
    path = store.save()

    assert path == tmp_path / "run5" / "graph.json"
    assert path.exists()

    reloaded = GraphStore.load(path)
    assert isinstance(reloaded.graph, DualGraph)
    assert reloaded.graph.run_id == "run5"
    assert reloaded.graph.target == "http://alvo"
    assert len(reloaded.graph.assets) == 1
    assert reloaded.graph.findings["F-1"].title == "SQLi"
    assert reloaded.graph.findings["F-1"].severity is Severity.HIGH
    assert reloaded.graph.tarefas[tarefa.id].objective == "testar login"
    assert reloaded.coverage_summary()["covered"] == 1


def test_save_e_atomico_sem_arquivo_temporario(tmp_path: Path) -> None:
    store = GraphStore.create(tmp_path, "run-atom", target="http://alvo")
    store.add_asset(AssetKind.HOST, "10.0.0.1")
    path = store.save()
    store.save()  # segunda escrita por cima
    run_dir = path.parent
    # o rename atomico nao deixa .tmp para tras
    assert [p.name for p in run_dir.iterdir()] == ["graph.json"]
    assert list(run_dir.glob("*.tmp")) == []


def test_view_resume_o_estado(tmp_path: Path) -> None:
    store = GraphStore.create(tmp_path, "run6", target="http://alvo")
    store.add_asset(AssetKind.HOST, "10.0.0.1")
    store.add_tarefa("recon", "enumerar")
    text = store.view()
    assert "run=run6" in text
    assert "assets=1" in text
    assert "recon" in text


def test_save_retry_quando_replace_falha(tmp_path: Path, monkeypatch) -> None:
    """C-007: os.replace falhando (leitor concorrente no Windows) e retentado."""
    import anubis.graph.store as store_mod

    store = GraphStore.create(tmp_path, "run-retry", target="http://alvo")
    store.add_asset("host", "10.0.0.1")

    calls = {"n": 0}
    real_replace = store_mod.os.replace

    def flaky(src, dst):
        calls["n"] += 1
        if calls["n"] == 1:
            raise PermissionError("arquivo em uso por outro processo")
        return real_replace(src, dst)

    monkeypatch.setattr(store_mod.os, "replace", flaky)
    store.save()  # nao pode levantar: retenta e persiste

    assert calls["n"] >= 2
    assert (tmp_path / "run-retry" / "graph.json").exists()
