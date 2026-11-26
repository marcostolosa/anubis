"""Executa o portal: ``python -m anubis.portal`` (uvicorn).

Em dev, rode o frontend em paralelo com ``npm run dev`` (Vite em :5173) e defina
``ANUBIS_PORTAL_CORS_ORIGINS='["http://localhost:5173"]'``. Em producao, compile o
frontend (``npm run build``) e sirva tudo por este processo.
"""

from __future__ import annotations

import os

import uvicorn


def main() -> None:
    host = os.environ.get("ANUBIS_PORTAL_HOST", "127.0.0.1")
    port = int(os.environ.get("ANUBIS_PORTAL_PORT", "8000"))
    uvicorn.run("anubis.portal:create_app", host=host, port=port, factory=True)


if __name__ == "__main__":
    main()
