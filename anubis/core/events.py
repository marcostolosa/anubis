"""Stream de eventos do run + canal de controle (cockpit do analista).

O motor emite eventos (fala do agente, tool-call, output, finding, fim) num
``transcript.jsonl`` dentro do diretorio de controle do run. O portal le esse
arquivo para o console ao vivo. O analista escreve de volta por dois arquivos:

- ``control.json`` -> ``{"interrupt": true}`` pede a parada entre turnos;
- ``inbox.jsonl``  -> uma linha ``{"text": "..."}`` por mensagem injetada no agente.

Tudo e baseado em arquivos de propósito: o scan roda numa thread do portal e o
canal de controle precisa atravessar essa fronteira sem estado compartilhado.
"""

from __future__ import annotations

import json
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol, runtime_checkable


def clip(text: str, limit: int = 4000) -> str:
    """Trunca ``text`` para o console (evita um transcript gigante)."""
    text = str(text)
    if len(text) <= limit:
        return text
    return text[:limit] + f"\n...[+{len(text) - limit} chars truncados]"


@runtime_checkable
class EventSink(Protocol):
    """Destino de eventos do run (JSONL em producao, no-op em testes)."""

    def emit(self, kind: str, **data: Any) -> None: ...
    def bind(self, agent: str) -> EventSink: ...


class NullSink:
    """Sink que descarta tudo (padrao quando o run nao tem diretorio de controle)."""

    def emit(self, kind: str, **data: Any) -> None:
        return None

    def bind(self, agent: str) -> NullSink:
        return self


class JsonlSink:
    """Grava eventos como JSONL, append atomico por linha, thread-safe.

    ``bind(agent)`` devolve um sink irmao que escreve no MESMO arquivo (e no mesmo
    lock) marcando os eventos com o nome do agente - cada worker tem o seu.
    """

    def __init__(
        self, path: Path, agent: str = "system", lock: threading.Lock | None = None
    ) -> None:
        self._path = Path(path)
        self._agent = agent
        self._lock = lock or threading.Lock()
        self._path.parent.mkdir(parents=True, exist_ok=True)

    def bind(self, agent: str) -> JsonlSink:
        return JsonlSink(self._path, agent, self._lock)

    def emit(self, kind: str, **data: Any) -> None:
        record = {
            "ts": datetime.now(UTC).isoformat(),
            "agent": self._agent,
            "kind": kind,
            **data,
        }
        line = json.dumps(record, ensure_ascii=False)
        with self._lock:
            with self._path.open("a", encoding="utf-8") as handle:
                handle.write(line + "\n")


class RunControl:
    """Le os arquivos de controle que o analista escreve (parada + inbox)."""

    def __init__(self, directory: Path) -> None:
        self._dir = Path(directory)
        self._control = self._dir / "control.json"
        self._inbox = self._dir / "inbox.jsonl"
        self._cursor = 0

    def should_stop(self) -> bool:
        """True se o analista pediu a parada (``control.json`` -> interrupt)."""
        try:
            data = json.loads(self._control.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return False
        return bool(data.get("interrupt"))

    def poll_inbox(self) -> list[str]:
        """Mensagens novas do analista desde a ultima leitura (uma por linha JSON)."""
        try:
            lines = self._inbox.read_text(encoding="utf-8").splitlines()
        except OSError:
            return []
        new = lines[self._cursor :]
        self._cursor = len(lines)
        out: list[str] = []
        for raw in new:
            try:
                text = str(json.loads(raw).get("text", "")).strip()
            except json.JSONDecodeError:
                continue
            if text:
                out.append(text)
        return out
