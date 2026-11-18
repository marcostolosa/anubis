"""Camada ④ — backend de sandbox Docker (imagem Kali).

Containers efêmeros por scan, com egress controlado. Toda execução de tool de
shell passa por aqui (nunca no host).

Skeleton: requer o extra `anubis-offsec[sandbox]` (docker SDK). Fase 1.
"""

from __future__ import annotations

from anubis.config.settings import SandboxSettings


class Sandbox:
    def __init__(self, settings: SandboxSettings) -> None:
        self.settings = settings

    def start(self) -> str:
        """Sobe o container e retorna o id. TODO(fase 1): docker SDK."""
        raise NotImplementedError("Sandbox.start — skeleton (fase 1).")

    def exec(self, command: str, timeout: int = 120) -> str:
        """Executa um comando no container. TODO(fase 1)."""
        raise NotImplementedError("Sandbox.exec — skeleton (fase 1).")

    def stop(self) -> None:
        """Descarta o container se efêmero. TODO(fase 1)."""
        raise NotImplementedError("Sandbox.stop — skeleton (fase 1).")
