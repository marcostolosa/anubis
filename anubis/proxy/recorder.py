"""Camada ④ — proxy MITM gravador + binding de evidência.

Captura requisição/resposta HTTP e vincula cada finding à evidência verbatim.
Tráfego cifrado em repouso (ver anubis.guard / INSTRUCTIONS 6).

Skeleton: baseado em mitmproxy; implementação na fase 1.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass
class Evidence:
    id: str
    request: bytes
    response: bytes


class Recorder:
    def start(self, port: int = 8788) -> None:
        """Sobe o proxy gravador com CA própria. TODO(fase 1)."""
        raise NotImplementedError("Recorder.start — skeleton (fase 1).")

    def bind(self, finding_id: str, evidence_id: str) -> None:
        """Liga um finding à evidência capturada. TODO(fase 1)."""
        raise NotImplementedError("Recorder.bind — skeleton (fase 1).")
