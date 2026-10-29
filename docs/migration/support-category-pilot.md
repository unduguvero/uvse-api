> **SUPERSEDED — HISTORICAL REFERENCE ONLY (2026-10-29).** The adapters, probes, tests and configuration described below have been removed from the independent FastAPI runtime. Do not execute these instructions or reintroduce shared keys, legacy tables, gateways or compatibility paths. Use [ADR 001](../architecture/decisions-independent-platform.md) and [the independent implementation sequence](blueprint.md). All implementation/status claims below describe the historical baseline only.

# Phase 3 — Support category read-only parity pilot

**Legacy source revision:** `undugufcms/main` at `f7a75894be4cee5af13aa905bd059ba791878ff3` (checked 2026-10-28).

## Exact legacy contract

- Django: `GET /api/helpdesk/categories` with `users.permissions.JWTAuth`, session and `web` audience validation. It returns only active `TicketCategory` rows ordered by `name`.
- Response fields: UUID `id`, `name`, `description`. Categories are owned by Django migrations in `helpdesk_ticketcategory`.
- FastAPI pilot: `GET /internal/migration/support/categories`; this uses the **same table on a disposable copy**, but is NOT a Django JWT/session authorization replacement.

The new route is disabled by default, requires a server-to-server secret and a dedicated read-only database URL, and is omitted from OpenAPI. It is not wired into web/mobile apps.

## Security requirements

Set `SUPPORT_PILOT_ENABLED=true` only for private shadow-read testing. Provide a random 32+ character `SUPPORT_PILOT_KEY`, and `LEGACY_READ_ONLY_DATABASE_URL` with a PostgreSQL account that has SELECT permission **only** on `public.helpdesk_ticketcategory`. Do not use production/writable Django credentials. The query connection also invokes `SET TRANSACTION READ ONLY` in PostgreSQL.

Example SQL, for an anonymized local copy, run by the database owner (replace placeholders):

```sql
CREATE ROLE uvse_shadow_reader LOGIN PASSWORD '<random-development-only-password>';
GRANT CONNECT ON DATABASE legacy_copy TO uvse_shadow_reader;
GRANT USAGE ON SCHEMA public TO uvse_shadow_reader;
GRANT SELECT ON public.helpdesk_ticketcategory TO uvse_shadow_reader;
```

Confirm no other grants exist. Do not expose this internal probe to an external network, browser, Android app or normal Next.js BFF.

## Automated verification

```bash
uv sync --group dev
uv run ruff check .
uv run ruff format --check .
uv run mypy src/
uv run pytest -q
```

Most tests use SQLite fixtures and run without external services. The isolated PostgreSQL test skips unless `UVSE_PILOT_TEST_ADMIN_URL` is provided explicitly. That test refuses any target except `postgresql` on localhost and a database named `uvse_pilot_test`. It creates a temporary table, one SELECT-only role, verifies its privileges and HTTP response, and cleans up.

CI provisions a **disposable PostgreSQL 17 service** at local port 5544 with an isolated `uvse_pilot_test` database. GitHub Actions may still fail before jobs start because of repository/platform configuration; a successful job run has not yet been observed.

For a manual local PostgreSQL integration run, create an **empty, disposable** database named `uvse_pilot_test` using a development PostgreSQL superuser. Then:

```bash
UVSE_PILOT_TEST_ADMIN_URL='postgresql+psycopg://<test-admin>:<test-password>@127.0.0.1:<port>/uvse_pilot_test' uv run pytest -q tests/test_support_category_postgres.py
```

Never run this test against the Django production database.

## Real Django vs FastAPI response comparison

1. Use a **disposable anonymized Django database copy** with known categories. Start the Django backend against that copy.
2. With a legitimate Django **Web-audience** test session, save only the JSON body from the legacy `GET /api/helpdesk/categories` response into a locally ignored file `django_categories.json`.
3. Run FastAPI with the internal pilot enabled, a SELECT-only connection to that exact same copy and a private migration key. Save its JSON response as `fastapi_categories.json`.
4. Compare normalized records (UUID case differences ignored; order and all exposed fields must match):

```bash
uv run python scripts/compare_support_categories.py django_categories.json fastapi_categories.json
```

The script exits 0 for parity, 1 for content differences, 2 for invalid input and reports only counts/index positions, not category contents. Do not commit the captured files, access tokens or migration key.

## Still required before traffic cutover

- Authoritative IAM contract for token validation, Web/Client/Admin audiences and exact resource scope.
- Denial tests for anonymous, expired, revoked and wrong-audience sessions using real Django-equivalent policy semantics.
- Contract tests for HTTP errors and Swagger/OpenAPI representation.
- Successful comparison against **the same restored Django PostgreSQL data**, not merely synthetic fixtures.
- Separate formal approval of schema/writer ownership and gateway rollback.

**Status:** internal read-only adapter and tests committed; no user-facing route or migrated Support auth yet.
