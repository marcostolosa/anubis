"""Camada ④ — backend de sandbox Docker (imagem Kali).

Containers efêmeros por scan, com egress controlado. Toda execução de tool de
shell passa por aqui (nunca no host).

Requer o extra ``anubis-offsec[sandbox]`` (docker SDK). O import do ``docker`` é
preguiçoso para que o módulo importe mesmo sem o pacote instalado.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from anubis.config.settings import SandboxSettings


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
        """Sobe o container (mantido vivo com ``sleep infinity``) e retorna o id."""
        try:
            import docker
        except ImportError as exc:  # pragma: no cover - depende do extra [sandbox]
            raise SandboxError(
                "docker SDK ausente — instale o extra: pip install 'anubis-offsec[sandbox]'"
            ) from exc

        try:
            self._client = docker.from_env()
            self._container = self._client.containers.run(
                self.settings.image,
                command=["sleep", "infinity"],
                detach=True,
                network=self.settings.network,
                tty=False,
                auto_remove=False,
            )
        except Exception as exc:  # noqa: BLE001 — qualquer erro do docker vira SandboxError
            raise SandboxError(f"falha ao iniciar o sandbox: {exc}") from exc

        self.container_id = self._container.id
        return self.container_id

    def exec(self, command: str, timeout: int = 120) -> ExecResult:
        """Executa ``command`` dentro do container e devolve stdout/stderr.

        O comando roda via ``/bin/sh -c`` para suportar pipes/redirecionamentos.
        """
        if self._container is None:
            raise SandboxError("sandbox não iniciado — chame start() antes de exec().")

        try:
            exit_code, output = self._container.exec_run(
                cmd=["/bin/sh", "-c", command],
                demux=True,
                tty=False,
            )
        except Exception as exc:  # noqa: BLE001
            raise SandboxError(f"falha ao executar no sandbox: {exc}") from exc

        stdout_b, stderr_b = output if isinstance(output, tuple) else (output, None)
        stdout = stdout_b.decode("utf-8", "replace") if stdout_b else ""
        stderr = stderr_b.decode("utf-8", "replace") if stderr_b else ""
        return ExecResult(exit_code=int(exit_code or 0), stdout=stdout, stderr=stderr)

    def stop(self) -> None:
        """Para e descarta o container se ``ephemeral``; senão apenas para."""
        if self._container is None:
            return
        try:
            self._container.stop(timeout=5)
            if self.settings.ephemeral:
                self._container.remove(force=True)
        except Exception:  # noqa: BLE001, S110 — cleanup best-effort, não deve derrubar o scan
            pass
        finally:
            self._container = None
            self.container_id = None
            if self._client is not None:
                try:
                    self._client.close()
                except Exception:  # noqa: BLE001, S110 — cleanup best-effort
                    pass
                self._client = None

    def __enter__(self) -> Sandbox:
        self.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self.stop()
