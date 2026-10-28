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

## Phase 2 — Support category shadow-read pilot

The [Django migration inventory](docs/migration/inventory.csv) maps the current repository's major business capabilities to target domains. The [Support category pilot](docs/migration/support-category-pilot.md) is a safe first read-only implementation exercise.

- Source: `undugufcms/helpdesk/api/user.py`, Django JWT-protected `GET /api/helpdesk/categories`.
- Internal FastAPI probe: `GET /internal/migration/support/categories` (hidden from OpenAPI).
- **Disabled by default.** To test manually, use an anonymized **copy** of the Django database, a SELECT-only database role, a 32+ character internal key, and `SUPPORT_PILOT_ENABLED=true`. See the runbook for security and comparison instructions.
- No IAM session migration or authorization parity is claimed; no Admin/Client app should call this probe. Django remains the exclusive owner of the legacy table and its migrations.

The automated pilot tests use isolated SQLite fixtures, not production data. Final PR acceptance still requires local CI, actual PostgreSQL parity, and review of the security and cutover gates.

## PostgreSQL shadow-read verification

Phase 3 adds a JSON response comparator, strict public-field validation, isolated Postgres role-permission integration test and a GitHub Actions PostgreSQL test service.

```bash
uv run ruff check .
uv run ruff format --check .
uv run mypy src/
uv run pytest -q
```

The optional PostgreSQL test only runs when `UVSE_PILOT_TEST_ADMIN_URL` explicitly points to a **localhost** database named `uvse_pilot_test`. In CI, that database is disposable and created by the PostgreSQL service. Local unit/route tests use disposable fixtures and require no external database. The pilot cannot be enabled in a production environment.

For a real Django/FastAPI comparison, use an anonymized Django database copy and capture only authorized JSON responses, then compare without printing their contents:

```bash
uv run python scripts/compare_support_categories.py django_categories.json fastapi_categories.json
```

See [the Support pilot runbook](docs/migration/support-category-pilot.md). No public route, migration ownership or authorization cutover is approved yet.

## Complete module and submodule architecture

Before implementing additional IAM/Finance/Support code, use the [complete target directory and file map](docs/architecture/target-file-map.md), the [Django-to-domain ownership table](docs/architecture/legacy-to-domain-map.md), and the [design-only JSON feature catalog](docs/architecture/planned-domains.json). These are *planned* modules; they do not enable routes, create Alembic tables or claim migrated features. The existing guarded Support pilot remains a separate internal read-only adapter.

## Architecture foundations — safety contracts and feature scaffolder

- [Server-declared audiences and fail-closed authorization contracts](docs/architecture/api-audiences.md). These are typed interfaces; **no operational IAM provider exists**.
- [Alembic table-ownership manifest and transfer gate](docs/migration/schema-ownership.md). The initial manifest owns zero Django tables.
- [Preview-first module generator](docs/architecture/scaffolding.md) and static cross-domain import checker.

```bash
uv run python scripts/check_architecture.py
uv run python scripts/scaffold_feature.py iam identities --layers schemas,service,policies
# Only after reviewing the preview, explicitly add --write.
uv run pytest -q
```

Scaffold generation never activates routes, registers background jobs, or creates a database migration. Check the draft PR and green local verification before integration. GitHub Actions is currently reporting startup failures before jobs execute; CI is not yet confirmed green.

## IAM legacy-session compatibility checkpoint

The first IAM migration checkpoint now includes a **disabled** Django session/audience
verification layer. It does **not** implement a production token decoder, current
membership/leadership eligibility lookup, login, token refresh or session writes.

- `domains/iam/authentication/legacy_policy.py`: exact JTI + session, audience,
  active state, MFA and account-deletion guards.
- `domains/iam/authentication/legacy_routes.py`: frozen legacy audience map,
  including specific MFA setup/deletion exceptions.
- `domains/iam/authentication/session_reader.py`: read-only Django session lookup
  with ambiguous/missing JTI denial.
- `domains/iam/authentication/legacy_request.py`: HTTP bridge for legacy routes,
  not registered in the application.
- [IAM migration checkpoint and remaining gates](docs/migration/iam-session-adapter.md).

```bash
uv run pytest -q tests/test_legacy_auth_policy.py tests/test_legacy_routes.py
uv run pytest -q tests/test_legacy_session_reader.py tests/test_legacy_request_adapter.py
uv run python scripts/check_architecture.py
```

Use the tests as parity specifications, **not** evidence of completed production
authentication. Django owns the session lifecycle and current eligibility until
an explicitly tested migration and traffic cutover.
