.PHONY: install dev lint type test db-up db-down sandbox clean portal web portal-rebuild

install:
	pip install -e .

dev:
	pip install -e ".[dev,sandbox,db]"
	pre-commit install || true

lint:
	ruff check anubis tests

type:
	mypy anubis

test:
	pytest -q

db-up:
	docker compose up -d db

db-down:
	docker compose down

sandbox:
	docker compose build sandbox

# Sobe a API (portal + Postgres) em Docker. API em http://localhost:8000.
# AVISO: nao rode `python -m anubis.portal` no host ao mesmo tempo - ele escuta em
# 127.0.0.1:8000 e SOMBREIA o container (o host passa a servir um dist velho).
portal:
	docker compose up -d db portal

# DEV DO FRONTEND EM TEMPO REAL (sem rebuild, sem cache de imagem):
# Vite HMR em http://localhost:5173 com /api -> :8000 (o portal Docker). Edite o
# frontend e veja na hora. Rode `make portal` antes (a API precisa estar no ar).
web:
	cd anubis/portal/frontend && npm install && npm run dev

# So quando quiser ASSAR o frontend novo no proprio :8000 (ex.: validar prod):
# rebuilda a imagem do portal e troca o container. Para o dia a dia, use `make web`.
portal-rebuild:
	docker compose build portal
	docker compose up -d --force-recreate portal

clean:
	find . -type d -name __pycache__ -prune -exec rm -rf {} + 2>/dev/null || true
	rm -rf .ruff_cache .mypy_cache .pytest_cache build dist *.egg-info
