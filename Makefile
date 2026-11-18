.PHONY: install dev lint type test db-up db-down sandbox clean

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

clean:
	find . -type d -name __pycache__ -prune -exec rm -rf {} + 2>/dev/null || true
	rm -rf .ruff_cache .mypy_cache .pytest_cache build dist *.egg-info
