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

import hashlib
import json
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from anubis.guard.redact import redact_value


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
        self,
        path: Path,
        agent: str = "system",
        lock: threading.Lock | None = None,
        chain: dict[str, Any] | None = None,
    ) -> None:
        self._path = Path(path)
        self._agent = agent
        self._lock = lock or threading.Lock()
        # Estado do hash-chain (O-010), COMPARTILHADO entre os sinks irmaos (bind):
        # todos escrevem o mesmo arquivo, entao a cadeia tem que ser unica e serial.
        self._chain: dict[str, Any] = chain if chain is not None else {"prev": "", "seq": 0}
        self._path.parent.mkdir(parents=True, exist_ok=True)

    def bind(self, agent: str) -> JsonlSink:
        return JsonlSink(self._path, agent, self._lock, self._chain)

    def emit(self, kind: str, **data: Any) -> None:
        with self._lock:
            # S-006: mascara segredos (keys, tokens, senhas) ANTES de persistir - uma
            # credencial colhida do alvo ou uma key do operador nao vai em claro ao
            # disco. Feito antes do hash para a verificacao bater no conteudo redigido.
            record: dict[str, Any] = {
                "ts": datetime.now(UTC).isoformat(),
                "agent": self._agent,
                "kind": kind,
                **{k: redact_value(v) for k, v in data.items()},
            }
            # Trilha de auditoria imutavel (O-010): cada linha carrega seq + prev_hash
            # e um hash que cobre seu conteudo encadeado ao anterior. Adulterar uma
            # linha quebra a verificacao de toda a cadeia a partir dela.
            self._chain["seq"] += 1
            prev = str(self._chain["prev"])
            record["seq"] = self._chain["seq"]
            record["prev_hash"] = prev
            record["hash"] = _chain_hash(prev, record)
            self._chain["prev"] = record["hash"]
            with self._path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(record, ensure_ascii=False) + "\n")


def _chain_hash(prev: str, record: dict[str, Any]) -> str:
    """sha256(prev + conteudo canonico do record sem o proprio hash)."""
    body = {k: v for k, v in record.items() if k != "hash"}
    canonical = json.dumps(body, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256((prev + canonical).encode("utf-8")).hexdigest()


def verify_chain(path: Path) -> tuple[bool, int | None]:
    """Verifica a integridade do hash-chain de um JSONL (O-010).

    Devolve ``(True, None)`` quando intacto; ``(False, linha)`` na primeira linha
    (1-based) adulterada ou fora da cadeia.
    """
    prev = ""
    try:
        lines = Path(path).read_text(encoding="utf-8").splitlines()
    except OSError:
        return False, 1
    for i, raw in enumerate(lines, start=1):
        if not raw.strip():
            continue
        try:
            record = json.loads(raw)
        except json.JSONDecodeError:
            return False, i
        if record.get("prev_hash") != prev:
            return False, i
        if _chain_hash(prev, record) != record.get("hash"):
            return False, i
        prev = record["hash"]
    return True, None


class RunControl:
    """Le os arquivos de controle que o analista escreve (parada + inbox)."""

    def __init__(self, directory: Path) -> None:
        self._dir = Path(directory)
        self._control = self._dir / "control.json"
        self._inbox = self._dir / "inbox.jsonl"
        #: Um cursor por leitor (orchestrator + cada worker), para entrega roteada.
        #: Acessado por varias threads (planner + workers): protegido por lock (C-010).
        self._cursors: dict[str, int] = {}
        self._cursors_lock = threading.Lock()

    def should_stop(self) -> bool:
        """True se o analista pediu a parada (``control.json`` -> interrupt)."""
        return self._flag("interrupt")

    def should_terminate(self) -> bool:
        """True so quando o analista ENCERRA a sessao (lixeira do engajamento).

        Enquanto isso for False, o loop fica vivo (standby) e o sandbox NAO e
        destruido - o scan nunca encerra sozinho. O encerramento e sinalizado de
        duas formas: a flag ``terminate`` no control.json, OU a propria pasta do
        scan sumir (a lixeira apaga o diretorio) - o que vier primeiro.
        """
        if not self._dir.exists():
            return True
        return self._flag("terminate")

    def _flag(self, name: str) -> bool:
        try:
            data = json.loads(self._control.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return False
        return bool(isinstance(data, dict) and data.get(name))

    @staticmethod
    def _matches(to: str, reader: str) -> bool:
        """A mensagem com destino ``to`` e para o leitor ``reader``?

        ``all``/``todos``/``*`` = todos; ``master``/``orchestrator``/vazio = so o
        orchestrator; qualquer outro = nome exato do agente (ex.: ``recon-infra``).
        """
        to = (to or "master").strip().lower()
        reader = reader.strip().lower()
        if to in ("all", "todos", "*"):
            return True
        if to in ("master", "orchestrator", ""):
            return reader == "orchestrator"
        return to == reader

    def _read_for(self, reader: str, *, advance: bool) -> list[str]:
        try:
            lines = self._inbox.read_text(encoding="utf-8").splitlines()
        except OSError:
            return []
        with self._cursors_lock:
            start = self._cursors.get(reader, 0)
            out: list[str] = []
            for raw in lines[start:]:
                try:
                    msg = json.loads(raw)
                except json.JSONDecodeError:
                    continue
                text = str(msg.get("text", "")).strip()
                if text and self._matches(str(msg.get("to", "")), reader):
                    out.append(text)
            if advance:
                self._cursors[reader] = len(lines)
            return out

    def poll_inbox_for(self, reader: str) -> list[str]:
        """Mensagens novas enderecadas a ``reader`` (consome, cursor por leitor)."""
        return self._read_for(reader, advance=True)

    def peek_for(self, reader: str) -> bool:
        """Ha mensagem pendente para ``reader`` sem consumir (para o wait_for)."""
        return bool(self._read_for(reader, advance=False))

    def poll_inbox(self) -> list[str]:
        """Compat: mensagens para o orchestrator (master)."""
        return self.poll_inbox_for("orchestrator")
