"""Testes do parser do historico HTTP (anubis.portal.flows)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

import anubis.portal.flows as flows_mod
from anubis.portal.flows import flow_detail, list_flows


def _write_jsonl(proxy_dir: Path, rows: list[dict[str, object]]) -> None:
    proxy_dir.mkdir(parents=True, exist_ok=True)
    with (proxy_dir / "flows.jsonl").open("w", encoding="utf-8") as fh:
        for row in rows:
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")


def test_list_flows_fallback_jsonl(tmp_path: Path) -> None:
    proxy = tmp_path / "runs" / "proxy"
    _write_jsonl(
        proxy,
        [
            {
                "method": "GET",
                "url": "https://alvo/",
                "status": 200,
                "req_len": 0,
                "resp_len": 42,
                "content_type": "text/html; charset=utf-8",
            },
            {"method": "POST", "url": "https://alvo/login", "status": 302, "resp_len": 0},
        ],
    )
    items, has_detail = list_flows(proxy)
    assert has_detail is False  # jsonl nao carrega corpos
    assert len(items) == 2
    assert items[0]["method"] == "GET"
    assert items[0]["status"] == 200
    assert items[0]["content_type"] == "text/html"  # sem o parametro charset
    assert items[1]["method"] == "POST"


def test_list_flows_empty_when_nothing(tmp_path: Path) -> None:
    items, has_detail = list_flows(tmp_path / "runs" / "proxy")
    assert items == []
    assert has_detail is False


def test_flow_detail_none_without_mitm(tmp_path: Path) -> None:
    proxy = tmp_path / "runs" / "proxy"
    _write_jsonl(proxy, [{"method": "GET", "url": "https://alvo/", "status": 200}])
    # So ha jsonl (metadados); detalhe de corpo exige o .mitm.
    assert flow_detail(proxy, 0) is None


def test_list_flows_skips_bad_lines(tmp_path: Path) -> None:
    proxy = tmp_path / "runs" / "proxy"
    proxy.mkdir(parents=True, exist_ok=True)
    (proxy / "flows.jsonl").write_text(
        '{"method":"GET","url":"https://a/","status":200}\nnao-e-json\n\n',
        encoding="utf-8",
    )
    items, _ = list_flows(proxy)
    assert len(items) == 1
    assert items[0]["url"] == "https://a/"


def test_mitm_cache_nao_reparseia_arquivo_inalterado(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regra de performance: o ``.mitm`` nao pode ser re-parseado a cada chamada.

    A lista e polada de poucos em poucos segundos e cada clique de detalhe abre o
    mesmo arquivo; parsear tudo de novo toda vez deixava o viewer lento. Enquanto o
    arquivo nao muda (mesmo mtime+tamanho), lista e detalhe devem reusar o parse.
    Quando o arquivo cresce (run ao vivo), re-parseia uma unica vez.
    """
    flows_mod._CACHE.clear()
    proxy = tmp_path / "runs" / "proxy"
    proxy.mkdir(parents=True, exist_ok=True)
    mitm = proxy / "flows.mitm"
    mitm.write_bytes(b"x" * 10)

    calls = {"n": 0}

    def fake_parse(_path: Path) -> list[object]:
        calls["n"] += 1
        return []

    monkeypatch.setattr(flows_mod, "_parse_mitm", fake_parse)

    list_flows(proxy)
    list_flows(proxy)  # arquivo inalterado -> cache, sem novo parse
    flow_detail(proxy, 0)  # detalhe reusa o mesmo cache
    assert calls["n"] == 1, "arquivo inalterado foi parseado mais de uma vez"

    mitm.write_bytes(b"x" * 20)  # cresceu -> assinatura muda -> re-parseia 1x
    list_flows(proxy)
    assert calls["n"] == 2
