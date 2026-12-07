"""Executa o portal: ``python -m anubis.portal`` (uvicorn).

Em dev, rode o frontend em paralelo com ``npm run dev`` (Vite em :5173) e defina
``ANUBIS_PORTAL_CORS_ORIGINS='["http://localhost:5173"]'``. Em producao, compile o
frontend (``npm run build``) e sirva tudo por este processo.
"""

from __future__ import annotations

import os
import subprocess  # nosec B404 - usado so para `docker start` do projeto SysReptor

import uvicorn


def _maybe_start_sysreptor() -> None:
    """Sobe o SysReptor junto com o 4NUB15 (best-effort).

    Defina ``ANUBIS_PORTAL_SYSREPTOR_PROJECT`` com o nome do projeto docker-compose
    do seu SysReptor (ex.: ``sysreptor``). O portal inicia os containers
    desse projeto no boot. Importar o template continua por conta do usuario.
    """
    project = os.environ.get("ANUBIS_PORTAL_SYSREPTOR_PROJECT", "").strip()
    if not project:
        return
    try:
        docker_filter = f"label=com.docker.compose.project={project}"
        listed = subprocess.run(  # noqa: S603
            ["docker", "ps", "-aq", "--filter", docker_filter],  # noqa: S607
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        ids = listed.stdout.split()
        if ids:
            subprocess.run(  # noqa: S603
                ["docker", "start", *ids],  # noqa: S607
                capture_output=True,
                timeout=90,
                check=False,
            )
            print(f"[anubis.portal] SysReptor ({project}) iniciado: {len(ids)} container(s).")
        else:
            print(f"[anubis.portal] aviso: nenhum container do projeto {project!r} encontrado.")
    except Exception as exc:  # noqa: BLE001 - best-effort, nunca derruba o portal
        print(f"[anubis.portal] aviso: nao consegui iniciar o SysReptor: {exc}")


def _configure_logging() -> None:
    """Modo debug: ANUBIS_LOG_LEVEL=DEBUG mostra o log detalhado do motor (anubis.*)
    sem o ruido do litellm. Default INFO."""
    import logging

    level = os.environ.get("ANUBIS_LOG_LEVEL", "INFO").upper()
    logging.basicConfig(
        level=logging.WARNING,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    logging.getLogger("anubis").setLevel(level)


def main() -> None:
    _configure_logging()
    _maybe_start_sysreptor()
    host = os.environ.get("ANUBIS_PORTAL_HOST", "127.0.0.1")
    port = int(os.environ.get("ANUBIS_PORTAL_PORT", "8000"))
    uvicorn.run("anubis.portal:create_app", host=host, port=port, factory=True)


if __name__ == "__main__":
    main()
