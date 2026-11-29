"""Leitura do historico HTTP capturado pelo proxy de evidencia.

Le o dump binario ``flows.mitm`` (com corpos de requisicao e resposta) quando o
pacote ``mitmproxy`` esta disponivel - o caso dentro do container do portal.
Sem o pacote, cai para o ``flows.jsonl`` (so metadados) na lista, e o detalhe de
corpo fica indisponivel. Funciona igual para o dump do mitmproxy in-sandbox e
para flows exportados do Caido no mesmo formato.
"""

from __future__ import annotations

import json
from pathlib import Path
from threading import Lock
from typing import Any

#: Corpo maior que isto e truncado no detalhe (chars).
_BODY_CAP = 100_000
#: Teto de itens retornados na lista.
_LIST_CAP = 1000

#: Cache dos flows parseados, por arquivo. Parsear o ``.mitm`` inteiro e caro e
#: cresce com o run; sem cache a lista (polada a cada poucos segundos) e cada
#: clique de detalhe re-parseavam o arquivo todo - a origem da lentidao do viewer.
#: Chave = caminho; valor = (mtime_ns, size, flows). Enquanto o arquivo nao muda
#: a leitura e instantanea; quando cresce (run ao vivo) re-parseia uma vez so e
#: os cliques seguintes voltam a bater no cache. O lock serializa o parse para
#: que requisicoes concorrentes do mesmo arquivo nao o parseiem em duplicata.
_CACHE_LOCK = Lock()
_CACHE: dict[str, tuple[int, int, list[Any]]] = {}
#: Teto de arquivos distintos mantidos em cache (evita vazar memoria entre runs).
_CACHE_MAX = 8


def _parse_mitm(path: Path) -> list[Any] | None:
    """Parseia o dump ``.mitm`` do zero. ``None`` se o mitmproxy nao esta disponivel."""
    try:
        from mitmproxy import io as mitm_io
        from mitmproxy.exceptions import FlowReadException
    except Exception:  # noqa: BLE001 - pacote ausente fora do container
        return None
    flows: list[Any] = []
    try:
        with path.open("rb") as fh:
            reader = mitm_io.FlowReader(fh)
            try:
                for flow in reader.stream():
                    if getattr(flow, "request", None) is not None:
                        flows.append(flow)
            except FlowReadException:
                pass  # dump truncado/parcial (run ao vivo) - usa o que deu pra ler
    except OSError:
        return None
    return flows


def _load_mitm(path: Path) -> list[Any] | None:
    """Flows do dump ``.mitm`` com cache por (mtime, tamanho).

    Re-parseia apenas quando o arquivo muda; caso contrario devolve a lista ja
    parseada. ``None`` se o mitmproxy nao esta disponivel ou o arquivo sumiu.
    """
    try:
        st = path.stat()
    except OSError:
        return None
    key = str(path)
    sig = (st.st_mtime_ns, st.st_size)
    with _CACHE_LOCK:
        hit = _CACHE.get(key)
        if hit is not None and (hit[0], hit[1]) == sig:
            return hit[2]
        # Parseia sob o lock: um clique concorrente ao poll espera e reaproveita
        # este resultado em vez de parsear o mesmo arquivo de novo.
        flows = _parse_mitm(path)
        if flows is None:
            return None
        _CACHE[key] = (sig[0], sig[1], flows)
        if len(_CACHE) > _CACHE_MAX:
            for stale in list(_CACHE.keys())[: len(_CACHE) - _CACHE_MAX]:
                _CACHE.pop(stale, None)
        return flows


def _summary(idx: int, flow: Any) -> dict[str, Any]:
    req = flow.request
    resp = getattr(flow, "response", None)
    ctype = resp.headers.get("content-type", "") if resp else ""
    return {
        "index": idx,
        "method": req.method,
        "url": req.pretty_url,
        "status": resp.status_code if resp else None,
        "req_len": len(req.raw_content or b""),
        "resp_len": len(resp.raw_content or b"") if resp else 0,
        "content_type": ctype.split(";")[0].strip(),
    }


def list_flows(proxy_dir: Path, limit: int = _LIST_CAP) -> tuple[list[dict[str, Any]], bool]:
    """Resumo das requisicoes capturadas.

    Devolve ``(lista, tem_detalhe)``. ``tem_detalhe`` indica que a lista veio do
    ``.mitm`` com corpos (logo o detalhe req/resp esta disponivel por indice).
    """
    mitm = proxy_dir / "flows.mitm"
    if mitm.exists():
        flows = _load_mitm(mitm)
        if flows is not None:
            out = [_summary(i, f) for i, f in enumerate(flows)]
            return out[-limit:], True
    jsonl = proxy_dir / "flows.jsonl"
    meta: list[dict[str, Any]] = []
    if jsonl.exists():
        try:
            with jsonl.open(encoding="utf-8") as fh:
                for i, line in enumerate(fh):
                    stripped = line.strip()
                    if not stripped:
                        continue
                    try:
                        d = json.loads(stripped)
                    except json.JSONDecodeError:
                        continue
                    ctype = (d.get("content_type", "") or "")
                    meta.append(
                        {
                            "index": i,
                            "method": d.get("method", ""),
                            "url": d.get("url", ""),
                            "status": d.get("status"),
                            "req_len": int(d.get("req_len", 0) or 0),
                            "resp_len": int(d.get("resp_len", 0) or 0),
                            "content_type": ctype.split(";")[0].strip(),
                        }
                    )
        except OSError:
            pass
    return meta[-limit:], False


def _headers(obj: Any) -> list[list[str]]:
    out: list[list[str]] = []
    try:
        for k, v in obj.headers.items(multi=True):
            out.append([str(k), str(v)])
    except Exception:  # noqa: BLE001 - variacoes de versao do mitmproxy
        try:
            for k, v in obj.headers.items():
                out.append([str(k), str(v)])
        except Exception:  # noqa: BLE001,S110 - headers best-effort
            pass
    return out


def _body(obj: Any) -> tuple[str, bool]:
    """Corpo como texto. ``(texto, truncado)``; binario vira um marcador curto."""
    try:
        text = obj.get_text(strict=False)
    except Exception:  # noqa: BLE001
        text = None
    if text is None:
        raw = getattr(obj, "raw_content", None) or b""
        if not raw:
            return "", False
        return f"[binario: {len(raw)} bytes nao exibiveis como texto]", False
    if len(text) > _BODY_CAP:
        return text[:_BODY_CAP], True
    return text, False


def flow_detail(proxy_dir: Path, index: int) -> dict[str, Any] | None:
    """Detalhe completo (headers + corpos) de um flow por indice.

    ``None`` quando nao ha ``.mitm`` legivel ou o indice nao existe.
    """
    mitm = proxy_dir / "flows.mitm"
    if not mitm.exists():
        return None
    flows = _load_mitm(mitm)
    if not flows or index < 0 or index >= len(flows):
        return None
    flow = flows[index]
    req = flow.request
    resp = getattr(flow, "response", None)
    req_body, req_trunc = _body(req)
    response: dict[str, Any] | None = None
    if resp is not None:
        resp_body, resp_trunc = _body(resp)
        response = {
            "status": resp.status_code,
            "reason": getattr(resp, "reason", "") or "",
            "headers": _headers(resp),
            "body": resp_body,
            "body_truncated": resp_trunc,
        }
    return {
        "index": index,
        "request": {
            "method": req.method,
            "url": req.pretty_url,
            "http_version": getattr(req, "http_version", "") or "",
            "headers": _headers(req),
            "body": req_body,
            "body_truncated": req_trunc,
        },
        "response": response,
    }
