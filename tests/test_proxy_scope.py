"""Proxy de evidencia NAO-global: descoberta roda direto, so 2XX entra no historico.

Reversao da captura transparente: ferramentas de descoberta (nmap/ffuf/httpx/...) nao
passam mais pelo proxy (sem lentidao/ruido); o agente manda a requisicao-PoC pelo proxy
via -x e so respostas 2XX viram evidencia.
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from anubis.proxy import flowlog


def _flow(status: int) -> object:
    resp = SimpleNamespace(
        status_code=status,
        raw_content=b"body",
        headers=SimpleNamespace(get=lambda _k, _d="": "text/html"),
    )
    req = SimpleNamespace(method="GET", pretty_url="http://alvo/x", raw_content=b"")
    return SimpleNamespace(request=req, response=resp)


def test_flowlog_so_registra_2xx(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    out = tmp_path / "flows.jsonl"
    monkeypatch.setattr(flowlog, "_OUT", str(out))
    flowlog.response(_flow(200))
    flowlog.response(_flow(404))  # fuzzing noise - nao registra
    flowlog.response(_flow(301))  # redirect - nao registra
    flowlog.response(_flow(500))  # erro - nao registra
    lines = out.read_text(encoding="utf-8").splitlines() if out.exists() else []
    assert len(lines) == 1
    assert '"status": 200' in lines[0]


def test_proxy_runtime_nao_e_global() -> None:
    from anubis.config.settings import SandboxSettings
    from anubis.sandbox.docker import Sandbox

    sb = Sandbox(SandboxSettings())
    sb.evidence_proxy = True
    env, _ = sb._proxy_runtime()
    # Descoberta roda DIRETO: sem proxy global na env.
    assert "HTTP_PROXY" not in env
    assert "http_proxy" not in env
    assert "HTTPS_PROXY" not in env
    # Mas o endereco do proxy e a CA ficam disponiveis para o -x explicito em HTTPS.
    assert env["ANUBIS_PROXY"].startswith("http://127.0.0.1:")
    assert "REQUESTS_CA_BUNDLE" in env


def test_read_output_sem_id_nao_quebra(tmp_path: Path) -> None:
    from anubis.core.offload import read_offloaded

    ctx = SimpleNamespace(evidence_dir=tmp_path)
    out = read_offloaded(ctx, "")
    assert "nenhuma saida offloadada" in out or "informe output_id" in out
