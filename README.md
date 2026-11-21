# UVSE API

Independent FastAPI backend foundation for **Undugu Vero Social Ecosystem**.

Phases 1–4 establish API-owned persistence, organization/identity foundations,
invitation-only registration, exact legal consent, restricted continuation and
server-proved email verification with durable delivery. The service uses its own database, configuration, and
migrations. Historical Django code is reference material only; the runtime has
no Django token decoder, session reader, database adapter, or support parity probe.

The Client/Admin signup surface now includes persisted profile, optional private KYC,
real TOTP/recovery acknowledgement, mandatory Wallet PIN, exact summary confirmation,
atomic activation and the initial scoped business session/workspace. Phase 5 now adds
returning password/TOTP login, exact current workspace selection and one-use
refresh for actual business credential pairs, own-session management, and
fresh-TOTP workspace switching that replaces the scoped session atomically. Finance, Communications,
Support and Analytics remain unavailable. See [complete onboarding](docs/architecture/complete-onboarding.md)
for exact contracts, recovery, key-retention limits and persistence ownership.

KYC submissions require a typed National ID or passport number with matching
private image/PDF evidence. KRA PIN and certificate are optional together for
either identity route; partial pairs are rejected, and an authorized reviewer
must manually check a supplied pair in the official KRA PIN Checker. The API
does not call KRA. KYC remains optional and non-blocking for activation; see the
[current private-evidence contract](docs/architecture/complete-onboarding.md#private-kyc-and-notifications).

Phase 5's [internal login-proof foundation](docs/architecture/login-proof-foundation.md)
adds persisted password/TOTP challenges with rotated, one-use proof consumption.
The [returning-login composition](docs/architecture/returning-login.md) now adds
peer-first budgets, current eligibility, paged own-context discovery, renewed legal
consent and one-use issuance of an exact scoped 15-minute business session with
a rotating refresh credential. See [refresh transport](docs/architecture/refresh-transport.md)
for the strict replay/revocation contract and native-consumer boundary.
[Own-session management](docs/architecture/own-session-management.md) adds private
UUID-paged session metadata, same-audience own-device revocation, and explicit
Client/Admin logout-all with atomic security-version invalidation.

## Foundation

- Python 3.13, uv with the repository lockfile, FastAPI, and Pydantic Settings.
- SQLAlchemy 2.x sessions and Alembic migrations over API-owned metadata.
- `uvse_audit_record`, `uvse_outbox`, and `uvse_idempotency_record` as persistence foundations.
- Server-declared audience contracts and fail-closed authorization interfaces.
- Typed organization hierarchy, separate memberships/admin assignments/platform grants,
  Argon2id credentials, permanent first-admin reservation and opaque session storage.
- Redis and Celery bootstrap, health endpoints, domain import checks, and CI.

The mail dispatcher claims only email events, encrypts recoverable proofs and
distinguishes local delivery from SMTP provider acceptance. Notification inboxes
and final-delivery receipts remain future work. See [signup architecture](docs/architecture/invitation-signup.md)
and the [publication/email runbook](docs/operations/invitation-signup.md).

See [foundation storage operations](docs/operations/foundation-storage.md) for
transaction ownership, replay limits, lease fencing, audit privileges and test isolation.
See [organization/identity architecture](docs/architecture/organization-identity.md)
and the [first-admin runbook](docs/operations/first-admin-bootstrap.md) for operator provisioning and the implemented continuation. Bootstrap itself creates
pending records; only completed, proved onboarding activates them.

## Local development

```bash
uv sync --locked --group dev
cp .env.example .env
# Update both POSTGRES_PASSWORD and DATABASE_URL in local .env.
docker compose up -d
uv run alembic upgrade head
uv run uvicorn uvse_api.main:app --reload --reload-dir src/uvse_api
```

`DATABASE_URL` must point to this API's database. The example uses local PostgreSQL
on port 5543 and Redis on port 6381. Alembic owns the reviewed tables declared
in the [schema ownership manifest](src/uvse_api/infrastructure/database/ownership.json).
Run migrations and autogeneration only against an API-owned database.

The current HTTP surface is:

- `GET /health/live` — process liveness.
- `GET /health/ready` — PostgreSQL and Redis connectivity; HTTP 503 when unavailable.
- `GET /api/v1/platform/domains` — planned domain catalog.
- Invitation resolve/register, restricted resume/state/consent/email verification/logout,
  current legal documents and scoped Admin invitation lifecycle/history routes under `/api/v1`.
  See [exact contracts and restrictions](docs/architecture/invitation-signup.md#http-contracts).
- Profile, KYC/private downloads/scoped review, authenticator/recovery/PIN, summary/confirmation,
  bounded completion recovery, current business session, initial Client/Admin workspaces and
  authorized organization creation. OpenAPI is the authoritative DTO/route contract.
- `GET /docs`, `GET /redoc`, and `GET /openapi.json` — API documentation.

## Verification

```bash
uv lock --check
uv run ruff check .
uv run ruff format --check .
uv run mypy src/
uv run pyright
uv run python scripts/check_architecture.py
uv run pytest -q
```

Pytest uses four bounded `pytest-xdist` workers by default. PostgreSQL tests create
and drop an isolated schema per test, so those migrations can run concurrently.
Use `uv run pytest -q -n 0` for serial debugging or pass another worker count with
`-n N` when tuning local database load.

The [development policy](AGENTS.md#python-modernization-and-deprecation-policy)
keeps Python 3.13 typing, Pydantic v2 and SQLAlchemy 2.x conventions current.
Ruff enables only explicitly selected preview rules (currently UP052), Pyright
reports deprecated APIs as errors, and pytest treats deprecation/future warnings
as errors. Strict mypy remains enabled. Sync the locked dev environment before
using the repository's VS Code settings so editor and CI tools agree.

Unit and runtime tests run without external services. PostgreSQL integration
tests require `UVSE_TEST_DATABASE_URL` pointing to a disposable **localhost**
database named `uvse_foundation_test`. The fixtures refuse other hosts and
database names. CI supplies its own PostgreSQL 17 service and runs these tests
alongside the unit suite.

```bash
UVSE_TEST_DATABASE_URL='postgresql+psycopg://uvse_test_admin:temporary-local-only@127.0.0.1:5544/uvse_foundation_test' uv run pytest -q -m postgres
```

The PostgreSQL suite exercises real migration and storage behavior. To check a
local development database after applying migrations:

```bash
uv run alembic check
```

## Architecture and scaffolding

Use the [domain architecture](docs/architecture/domains.md),
[target file map](docs/architecture/target-file-map.md), and
[planned feature catalog](docs/architecture/planned-domains.json) to place new
work. Audience and authorization boundaries are described in
[API audiences](docs/architecture/api-audiences.md); migration ownership is
described in [schema ownership](docs/migration/schema-ownership.md).

The [feature scaffolder](docs/architecture/scaffolding.md) previews files without
activating routes, registering jobs, or creating migrations:

```bash
uv run python scripts/scaffold_feature.py notifications templates --layers schemas,service,policies
# Review the preview before adding --write.
```

Mobile reuses its existing UI/tokens and generated API contracts in a separate
repository. Web Client/Admin parity remains Phase 7; no Django runtime is used.
