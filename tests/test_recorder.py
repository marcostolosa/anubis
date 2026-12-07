"""Testes do proxy gravador (``anubis.proxy.recorder.Recorder``).

Cobre a parte sem processo externo: leitura de ``flows.jsonl``, binding
finding->evidencia em disco (idempotente e resiliente a JSON corrompido), o erro
quando o ``mitmdump`` esta ausente e o ``stop`` sem processo. Subir o mitmdump de
verdade fica fora (depende do binario e abre porta).
"""

from __future__ import annotations

from pathlib import Path

import pytest

import anubis.proxy.recorder as recorder_mod
from anubis.proxy.recorder import Recorder, RecorderError


def test_ca_cert_path(tmp_path: Path) -> None:
    rec = Recorder(tmp_path / "proxy")
    assert rec.ca_cert_path() == tmp_path / "proxy" / "mitm" / "mitmproxy-ca-cert.pem"


def test_recent_flows_sem_arquivo(tmp_path: Path) -> None:
    assert Recorder(tmp_path / "proxy").recent_flows() == []


def test_recent_flows_le_e_respeita_limite(tmp_path: Path) -> None:
    rec = Recorder(tmp_path / "proxy")
    rec.storage_dir.mkdir(parents=True, exist_ok=True)
    linhas = [f'{{"url":"http://x/{i}"}}' for i in range(5)]
    linhas.insert(2, "nao-e-json")  # linha corrompida e ignorada
    rec.flows_jsonl.write_text("\n".join(linhas), encoding="utf-8")
    out = rec.recent_flows(limit=3)
    assert len(out) == 3  # so as 3 ultimas validas
    assert all("url" in d for d in out)


def test_start_sem_mitmdump_levanta(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(recorder_mod.shutil, "which", lambda name: None)
    rec = Recorder(tmp_path / "proxy")
    with pytest.raises(RecorderError, match="mitmdump ausente"):
        rec.start()


def test_bind_cria_e_e_idempotente(tmp_path: Path) -> None:
    rec = Recorder(tmp_path / "proxy")
    rec.bind("F-1", "ev-a")
    rec.bind("F-1", "ev-a")  # repetido nao duplica
    rec.bind("F-1", "ev-b")
    import json

    data = json.loads(rec.bindings_path.read_text(encoding="utf-8"))
    assert data == {"F-1": ["ev-a", "ev-b"]}


def test_bind_recupera_de_json_corrompido(tmp_path: Path) -> None:
    rec = Recorder(tmp_path / "proxy")
    rec.storage_dir.mkdir(parents=True, exist_ok=True)
    rec.bindings_path.write_text("{lixo", encoding="utf-8")
    rec.bind("F-9", "ev-x")  # nao levanta; recomeca o mapa
    import json

    assert json.loads(rec.bindings_path.read_text(encoding="utf-8")) == {"F-9": ["ev-x"]}


def test_stop_sem_processo_e_noop(tmp_path: Path) -> None:
    rec = Recorder(tmp_path / "proxy")
    rec.stop()  # nao levanta quando nunca iniciou
    assert rec.port is None
