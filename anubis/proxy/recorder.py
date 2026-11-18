"""Camada ④ — proxy MITM gravador + binding de evidência.

Sobe um ``mitmdump`` (mitmproxy) com uma CA própria gerada num ``confdir`` isolado,
gravando todo o tráfego capturado num arquivo de flows. Cada finding pode ser
vinculado a uma evidência (requisição/resposta) capturada — por ora o binding é um
mapa simples em disco (JSON); o armazenamento cifrado entra na fase 5/guard.
"""

from __future__ import annotations

import json
import shutil
import socket
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path


class RecorderError(RuntimeError):
    """Falha ao subir/operar o proxy gravador."""


@dataclass
class Evidence:
    id: str
    request: bytes
    response: bytes


class Recorder:
    """Proxy gravador baseado em mitmproxy (``mitmdump``).

    ``storage_dir`` guarda a CA (``mitm/``), os flows capturados (``flows.mitm``) e
    o mapa de binding finding↔evidência (``bindings.json``).
    """

    def __init__(self, storage_dir: Path | str = "anubis_runs/proxy") -> None:
        self.storage_dir = Path(storage_dir)
        self.confdir = self.storage_dir / "mitm"
        self.flows_path = self.storage_dir / "flows.mitm"
        self.bindings_path = self.storage_dir / "bindings.json"
        self.port: int | None = None
        self._process: subprocess.Popen[bytes] | None = None

    def start(self, port: int = 8788) -> None:
        """Sobe o proxy gravador com CA própria, capturando tráfego para disco."""
        mitmdump = shutil.which("mitmdump")
        if mitmdump is None:
            raise RecorderError(
                "mitmdump ausente — instale o mitmproxy para capturar evidência."
            )

        self.storage_dir.mkdir(parents=True, exist_ok=True)
        self.confdir.mkdir(parents=True, exist_ok=True)

        try:
            self._process = subprocess.Popen(  # noqa: S603 — binário resolvido por which, args fixos
                [
                    mitmdump,
                    "--set",
                    f"confdir={self.confdir}",
                    "--listen-port",
                    str(port),
                    "--save-stream-file",
                    str(self.flows_path),
                    "--quiet",
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        except OSError as exc:
            raise RecorderError(f"falha ao iniciar o mitmdump: {exc}") from exc

        # Popen OK não garante o proxy no ar: aguarda a porta abrir, e falha se o
        # processo morreu nesse meio-tempo.
        if not self._await_ready(port, deadline_s=5.0):
            code = self._process.poll() if self._process else None
            self.stop()
            raise RecorderError(
                f"mitmdump não ficou pronto na porta {port}"
                + (f" (saiu com código {code})" if code is not None else " (timeout)")
            )

        self.port = port

    def _await_ready(self, port: int, deadline_s: float) -> bool:
        deadline = time.monotonic() + deadline_s
        while time.monotonic() < deadline:
            if self._process is None or self._process.poll() is not None:
                return False  # processo morreu
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(0.25)
                if sock.connect_ex(("127.0.0.1", port)) == 0:
                    return True
            time.sleep(0.1)
        return False

    def bind(self, finding_id: str, evidence_id: str) -> None:
        """Liga um finding à evidência capturada (mapa simples em disco)."""
        self.storage_dir.mkdir(parents=True, exist_ok=True)
        bindings: dict[str, list[str]] = {}
        if self.bindings_path.exists():
            try:
                bindings = json.loads(self.bindings_path.read_text(encoding="utf-8"))
            except (json.JSONDecodeError, OSError):
                bindings = {}
        bindings.setdefault(finding_id, [])
        if evidence_id not in bindings[finding_id]:
            bindings[finding_id].append(evidence_id)
        self.bindings_path.write_text(
            json.dumps(bindings, indent=2, ensure_ascii=False), encoding="utf-8"
        )

    def stop(self) -> None:
        """Encerra o proxy (best-effort)."""
        if self._process is None:
            return
        self._process.terminate()
        try:
            self._process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self._process.kill()
        finally:
            self._process = None
            self.port = None

    def __enter__(self) -> Recorder:
        self.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self.stop()
