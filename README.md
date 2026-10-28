# UVSE API

Modular FastAPI migration destination for **Undugu Vero Social Ecosystem**.

The existing [Django backend](https://github.com/miannilisso/undugufcms) remains the system of record for identity, payments, membership, consent, audit, and legacy data until each capability passes an explicit cutover. This repository does not yet expose working IAM, wallet, finance, or onboarding operations.

## Foundation

- Python 3.13, uv, FastAPI, Pydantic Settings
- Explicit planned-domain registry: IAM, Organizations, Finance, Notifications, Communications, Support, Analytics
- SQLAlchemy 2.x session provider, Alembic migration framework (initially no claimed tables)
- Redis and Celery bootstrap
- Liveness/readiness endpoints, strict typing, automated smoke tests and CI

## Local development

```bash
uv sync --group dev
cp .env.example .env
# Update both POSTGRES_PASSWORD and DATABASE_URL in local .env.
docker compose up -d
uv run uvicorn uvse_api.main:app --reload --reload-dir src/uvse_api
```

- `GET /health/live` — process is running; **not** proof of database readiness
- `GET /health/ready` — PostgreSQL and Redis reachable; returns HTTP 503 otherwise
- `GET /api/v1/platform/domains` — planned module catalog, not business endpoints
- `GET /docs` — generated OpenAPI documentation

```bash
uv run ruff check .
uv run ruff format --check .
uv run mypy src/
uv run pytest -q
uv run alembic check
```

Database migrations require `DATABASE_URL`. Create an Alembic revision only after introducing a FastAPI-owned model and explicitly importing it in `alembic/env.py`. **Never run experimental Alembic autogeneration against a Django-managed production database.**

The first local `uv sync` will produce `uv.lock`; commit a reviewed lockfile before making the migration foundation a production dependency.

## Repository boundaries

- [Migration blueprint](docs/migration/blueprint.md)
- [Domain architecture](docs/architecture/domains.md)
- [Admin and Client web apps](https://github.com/miannilisso/uvse-web)
- Mobile apps live in their dedicated client/admin workspace.

The migration starts with low-risk read-only capability parity. Existing API contracts, authorization boundaries, and financial/audit records must be retained.
