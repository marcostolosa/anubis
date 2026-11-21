"""Camada ④ - backend de sandbox Docker (imagem Kali).

Containers efêmeros por scan, com egress controlado. Toda execução de tool de
shell passa por aqui (nunca no host).

Requer o extra ``anubis-offsec[sandbox]`` (docker SDK). O import do ``docker`` é
preguiçoso para que o módulo importe mesmo sem o pacote instalado.
"""

from __future__ import annotations

import logging
import threading
from dataclasses import dataclass
from typing import Any

from anubis.config.settings import SandboxSettings

logger = logging.getLogger(__name__)


class SandboxError(RuntimeError):
    """Falha ao subir/operar o container do sandbox."""


@dataclass
class ExecResult:
    """Resultado de um comando no sandbox."""

    exit_code: int
    stdout: str
    stderr: str

    @property
    def output(self) -> str:
        """stdout + stderr num único bloco (o que a tool `shell` devolve)."""
        parts = []
        if self.stdout:
            parts.append(self.stdout)
        if self.stderr:
            parts.append(self.stderr if not self.stdout else f"[stderr]\n{self.stderr}")
        return "\n".join(parts).strip()


class Sandbox:
    """Container efêmero a partir de ``settings.image`` na rede ``settings.network``."""

    def __init__(self, settings: SandboxSettings) -> None:
        self.settings = settings
        self._client: Any = None  # docker.DockerClient
        self._container: Any = None  # docker.models.containers.Container
        self.container_id: str | None = None

    def start(self) -> str:
        """Garante a rede dedicada, sobe o container e retorna seu id."""
        try:
            import docker
        except ImportError as exc:  # pragma: no cover - depende do extra [sandbox]
            raise SandboxError(
                "docker SDK ausente - instale o extra: pip install 'anubis-offsec[sandbox]'"
            ) from exc

        try:
            self._client = docker.from_env()
            self._client.ping()
            self._ensure_network(docker)
            self._container = self._client.containers.run(
                self.settings.image,
                command=["sleep", "infinity"],
                detach=True,
                network=self.settings.network,
                tty=False,
                auto_remove=False,
                cap_drop=["ALL"],
                cap_add=["NET_RAW", "NET_ADMIN"],
                security_opt=["no-new-privileges:true"],
                mem_limit=self.settings.memory_limit,
                pids_limit=self.settings.pids_limit,
                labels={
                    "io.anubis.role": "sandbox",
                    "io.anubis.ephemeral": str(self.settings.ephemeral).lower(),
                },
            )
        except Exception as exc:  # noqa: BLE001 - qualquer erro do docker vira SandboxError
            raise SandboxError(f"falha ao iniciar o sandbox: {exc}") from exc

        self.container_id = self._container.id
        return self.container_id

    def _ensure_network(self, docker_mod: Any) -> None:
        """Obtém ou cria a rede dedicada com política explícita de egress."""
        try:
            self._client.networks.get(self.settings.network)
            return
        except docker_mod.errors.NotFound:
            if not self.settings.auto_create_network:
                raise SandboxError(
                    f"rede Docker {self.settings.network!r} ausente; "
                    "crie-a ou ligue ANUBIS_SANDBOX_AUTO_CREATE_NETWORK"
                ) from None

        self._client.networks.create(
            self.settings.network,
            driver="bridge",
            internal=self.settings.network_internal,
            check_duplicate=True,
            labels={
                "io.anubis.managed": "true",
                "io.anubis.network-policy": (
                    "internal" if self.settings.network_internal else "egress"
                ),
            },
        )

    def exec(self, command: str, timeout: int = 120) -> ExecResult:
        """Executa ``command`` dentro do container e devolve stdout/stderr.

        O comando roda via ``/bin/sh -c`` sob o ``timeout(1)`` do coreutils, que
        MATA o processo no container ao estourar (exit 124). Como ``exec_run`` do
        docker SDK não tem timeout próprio, a chamada roda numa thread com um
        backstop (``join``) para que uma chamada travada nunca pendure o scan.
        """
        if self._container is None:
            raise SandboxError("sandbox não iniciado - chame start() antes de exec().")

        wrapped = ["timeout", "--signal=KILL", str(int(timeout)), "/bin/sh", "-c", command]
        box: dict[str, Any] = {}

        def _run() -> None:
            try:
                code, output = self._container.exec_run(cmd=wrapped, demux=True, tty=False)
                box["code"], box["output"] = code, output
            except Exception as exc:  # noqa: BLE001 - propagado como SandboxError na thread chamadora
                box["error"] = exc

        worker = threading.Thread(target=_run, daemon=True)
        worker.start()
        worker.join(timeout + 10)  # backstop: protege contra a própria chamada do SDK travar
        if worker.is_alive():
            return ExecResult(
                exit_code=124, stdout="", stderr=f"[timeout] comando excedeu {timeout}s"
            )
        if "error" in box:
            raise SandboxError(f"falha ao executar no sandbox: {box['error']}")

        output = box.get("output")
        stdout_b, stderr_b = output if isinstance(output, tuple) else (output, None)
        stdout = stdout_b.decode("utf-8", "replace") if stdout_b else ""
        stderr = stderr_b.decode("utf-8", "replace") if stderr_b else ""
        return ExecResult(exit_code=int(box.get("code") or 0), stdout=stdout, stderr=stderr)

    def stop(self) -> None:
        """Para e descarta o container se ``ephemeral``; senão apenas para."""
        if self._container is None:
            return
        try:
            self._container.stop(timeout=5)
            if self.settings.ephemeral:
                self._container.remove(force=True)
        except Exception as exc:  # noqa: BLE001 - cleanup best-effort
            logger.debug("falha ao parar/remover sandbox: %s", type(exc).__name__)
        finally:
            self._container = None
            self.container_id = None
            if self._client is not None:
                try:
                    self._client.close()
                except Exception as exc:  # noqa: BLE001 - cleanup best-effort
                    logger.debug("falha ao fechar cliente Docker: %s", type(exc).__name__)
                self._client = None

    def __enter__(self) -> Sandbox:
        self.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self.stop()
