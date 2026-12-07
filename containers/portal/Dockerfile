# ANUBIS - Portal do Consultor (backend FastAPI + frontend buildado na mesma imagem).
# Multi-stage: Node builda o frontend (Vite) -> Python serve a API e o estatico numa
# porta so (8000). Sobe via `docker compose up -d` junto do Postgres.

# --- Stage 1: build do frontend (Vite) ----------------------------------------
FROM node:22-bookworm-slim AS web
WORKDIR /src/anubis/portal/frontend
COPY anubis/portal/frontend/package.json anubis/portal/frontend/package-lock.json* ./
RUN npm install
COPY anubis/portal/frontend/ ./
RUN npm run build

# --- Stage 2: runtime Python ---------------------------------------------------
FROM python:3.12-slim-bookworm
ENV PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /app

# docker CLI estatico: o portal usa o SDK (via socket) para subir o sandbox e o
# CLI `docker` (subprocess) para dar start no projeto do SysReptor.
ARG DOCKER_CLI_VERSION=27.3.1
# TARGETARCH e setado pelo buildkit (host arch no `docker compose build`). Baixa o
# Docker CLI estatico da arquitetura certa: sem isso, um build ARM (ex.: Mac Apple
# Silicon) ganhava um binario x86_64 e o `docker` subprocess (auto-start do SysReptor)
# quebrava com "exec format error".
ARG TARGETARCH
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates git \
    && case "${TARGETARCH:-amd64}" in \
         arm64) DARCH=aarch64 ;; \
         *) DARCH=x86_64 ;; \
       esac \
    && curl -fsSL "https://download.docker.com/linux/static/stable/${DARCH}/docker-${DOCKER_CLI_VERSION}.tgz" -o /tmp/d.tgz \
    && tar -xzf /tmp/d.tgz -C /tmp \
    && install -m 0755 /tmp/docker/docker /usr/local/bin/docker \
    && rm -rf /tmp/d.tgz /tmp/docker \
    && rm -rf /var/lib/apt/lists/*

# Node + Claude Code CLI: o backend de assinatura 'claude' faz shell-out para
# `claude --print` usando o token OAuth (CLAUDE_CODE_OAUTH_TOKEN). Reaproveita o
# node do stage web (mesma base bookworm) e instala o CLI globalmente.
COPY --from=web /usr/local/bin/node /usr/local/bin/node
COPY --from=web /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/npm
RUN ln -sf /usr/local/lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm \
    && npm install -g @anthropic-ai/claude-code \
    && claude --version \
    && rm -rf /root/.npm

# Dependencias + pacote (editable: o frontend_dist default resolve para /app/anubis).
COPY pyproject.toml README.md ./
COPY anubis/ ./anubis/
RUN pip install -e ".[portal,sandbox,mcp,db]" mitmproxy

# Frontend buildado servido pelo proprio backend (mesma origem, sem CORS/Vite).
COPY --from=web /src/anubis/portal/frontend/dist ./anubis/portal/frontend/dist

# Usuario non-root (S6471). Os mountpoints dos volumes nomeados precisam existir e
# pertencer ao usuario ANTES do mount: um volume vazio herda esta dona na 1a subida
# (volume ja existente e root continua root -> recrie com `docker volume rm`).
# O acesso ao /var/run/docker.sock vem do `group_add` no docker-compose (GID do
# grupo dono do socket no host; Docker Desktop = 0).
RUN useradd --create-home --uid 1000 anubis \
    && mkdir -p /app/anubis_portal_data /app/anubis_runs \
    && chown -R anubis:anubis /app
USER anubis

EXPOSE 8000
CMD ["python", "-m", "anubis.portal"]
