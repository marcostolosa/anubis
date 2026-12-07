"""Addon do mitmproxy: registra cada resposta como uma linha JSON em flows.jsonl.

Roda DENTRO do interpretador do ``mitmdump`` (que tem o pacote ``mitmproxy``); nao
e importado pelo processo do portal. Serve para dar ao agente/LLM uma visao do
trafego capturado atraves da tool ``proxy_flows`` (o runner liga via ``-s``).

O caminho de saida vem da env ``ANUBIS_FLOWLOG`` (default ``flows.jsonl``).
"""

from __future__ import annotations

import json
import os
import time
from typing import Any

_OUT = os.environ.get("ANUBIS_FLOWLOG", "flows.jsonl")


def response(flow: Any) -> None:  # mitmproxy hook (nome fixo)
    """Chamado pelo mitmproxy quando uma resposta completa e recebida."""
    try:
        resp = getattr(flow, "response", None)
        # So respostas 2XX entram no historico (requisicao-PoC bem-sucedida); 404 de
        # fuzzing, erros e redirects nao viram evidencia e nao poluem a visao do agente.
        if resp is None or not (200 <= resp.status_code < 300):
            return
        req = flow.request
        line = {
            "ts": round(time.time(), 3),
            "method": req.method,
            "url": req.pretty_url,
            "status": resp.status_code if resp else None,
            "req_len": len(req.raw_content or b""),
            "resp_len": len(resp.raw_content or b"") if resp else 0,
            "content_type": (resp.headers.get("content-type", "") if resp else ""),
        }
        with open(_OUT, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(line, ensure_ascii=False) + "\n")
    except Exception:  # noqa: BLE001,S110 - um addon nunca pode derrubar o proxy
        pass
