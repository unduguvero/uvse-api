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
fresh-TOTP workspace switching that replaces the scoped session atomically.
See [complete onboarding](docs/architecture/complete-onboarding.md) for exact
contracts, recovery, key-retention limits and persistence ownership.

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

The API persists scoped notification inboxes and dispatches email from an
outbox. Recoverable proofs use encryption. Resend provider acceptance and
delivery events are recorded separately. Hosted worker and provider delivery
still require operational acceptance. See the [signup architecture](docs/architecture/invitation-signup.md)
and [publication and email runbook](docs/operations/invitation-signup.md).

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
- `GET /api/v1/platform/domains` — source implementation status by domain. A
  partial domain has implemented routes and outstanding scope. Use the scoped
  API and environment settings for operation availability.
- Invitation resolve/register, restricted resume/state/consent/email verification/logout,
  current legal documents and scoped Admin invitation lifecycle/history routes under `/api/v1`.
  See [exact contracts and restrictions](docs/architecture/invitation-signup.md#http-contracts).
- Profile, KYC/private downloads/scoped review, authenticator/recovery/PIN, summary/confirmation,
  bounded completion recovery, current business session, initial Client/Admin workspaces and
  authorized organization creation. OpenAPI is the authoritative DTO/route contract.
- Scoped community administration, member and organization wallets, recipient
  lookup, quotes, requests and approvals, Branch financial eligibility and activation fees.
- Finance and Grow routes cover contributions, Merry-Go-Round, personal savings,
  fixed deposits, share capital, program catalogue and enrollment, CBO subscriptions,
  and payment provider cases and statements. Some mutations are restricted to the
  dedicated local sandbox. Provider settlement requires separate authorization.
  Loan catalogue, drafts and guarantee consent are deferred from the Android release.
- `GET /docs`, `GET /redoc`, and `GET /openapi.json` — API documentation.

See the [router composition](src/uvse_api/api/router.py) for current route owners
and the [production release decision](docs/implementation/uvse-production-go-no-go.md)
for the outstanding acceptance gates.

## Isolated local-production API rehearsal

`compose.local-prod.yaml` is separate from the existing development and
protected E2E Compose projects. It uses its own `uvse-localprod` project and
PostgreSQL volume, binds only the API and PostgreSQL ports to loopback
(`8500` and `5746` by default), pins PostgreSQL 17, Redis 8, Python 3.13 and
uv images by digest, and disables outbound IP masquerading on its Docker
bridge so loopback-published ports remain reachable from the host. This is not
a strict egress firewall: host-gateway access or environment-specific routing
may still permit outbound connections. Daraja integrations are explicitly
disabled, and no email, KYC, payment, or other external provider credentials
are included. Never use production credentials or data in this rehearsal.

Create a private temporary env file containing a newly generated,
URL-safe `UVSE_LOCAL_PROD_DB_PASSWORD`; keep it outside the repository and
never reuse a development or production credential. Do not copy the existing
E2E environment or volume. Before starting, confirm the selected project is
the intended local project and that ports `8500` and `5746` are available.
If using a worktree concurrently, choose a unique Compose project and
non-conflicting ports.

```bash
set -eu
: "${XDG_RUNTIME_DIR:?XDG_RUNTIME_DIR must be set}"
install -d -m 700 "$XDG_RUNTIME_DIR/uvse-localprod"
LOCAL_ENV_FILE="$XDG_RUNTIME_DIR/uvse-localprod/compose.env"
test ! -e "$LOCAL_ENV_FILE"
python -c 'import secrets; print("UVSE_LOCAL_PROD_DB_PASSWORD=" + secrets.token_urlsafe(32))' \
  > "$LOCAL_ENV_FILE"
printf 'UVSE_LOCAL_PROD_API_TAG=%s\n' "$(git rev-parse --short=12 HEAD)" \
  >> "$LOCAL_ENV_FILE"
chmod 600 "$LOCAL_ENV_FILE"

docker compose --env-file "$LOCAL_ENV_FILE" -p uvse-localprod \
  -f compose.local-prod.yaml config --quiet
docker compose --env-file "$LOCAL_ENV_FILE" -p uvse-localprod \
  -f compose.local-prod.yaml --profile application --profile migration build api migrate
docker compose --env-file "$LOCAL_ENV_FILE" -p uvse-localprod \
  -f compose.local-prod.yaml up -d postgres redis
docker compose --env-file "$LOCAL_ENV_FILE" -p uvse-localprod \
  -f compose.local-prod.yaml --profile migration run --rm migrate
docker compose --env-file "$LOCAL_ENV_FILE" -p uvse-localprod \
  -f compose.local-prod.yaml --profile application up -d --wait --wait-timeout 120 api
curl --fail http://127.0.0.1:8500/health/ready
docker compose --env-file "$LOCAL_ENV_FILE" -p uvse-localprod \
  -f compose.local-prod.yaml --profile application --profile migration down
```

The API and migration services share an image tagged with the checked-out
commit, and the explicit build step prevents Docker from silently reusing a
stale fixed `:local` image tag. Migrations are a separate explicit job and
never run automatically on API startup. The final `down` stops only this
Compose project and preserves its local PostgreSQL volume; do not add `-v`.
This rehearsal uses synthetic local
data only. Secrets required by KYC, proof encryption, or Wallet PIN flows
remain unset and those features must fail closed until separately generated
for this environment. A dedicated Celery worker is not configured because
this repository currently supplies the Celery bootstrap but no worker task
deployment contract. This is not a HOSTAFRICA deployment profile or a
production acceptance claim.

## Finance sandbox with Daraja

Use `compose.finance-sandbox.yaml` as an explicit override of
`compose.local-prod.yaml` with Docker Compose 2.33.1 or later. It shares the
same API image and migration job and uses a separate project and PostgreSQL
volume. PostgreSQL listens on `127.0.0.1:5747` and the API on
`127.0.0.1:8501` by default. The API uses staging settings. The image binds the platform-provided `PORT`
when present and defaults to 8000 for this local stack. Only the API
joins the outbound bridge, and the payment adapter targets Daraja sandbox.

Create a new private env file outside the checkout with a generated
`UVSE_LOCAL_PROD_DB_PASSWORD` and an `UVSE_LOCAL_PROD_API_TAG` for the
current commit. Supply these sandbox-specific names through the local secret
store:

- `UVSE_FINANCE_SANDBOX_CONSUMER_KEY`, `UVSE_FINANCE_SANDBOX_CONSUMER_SECRET`,
  `UVSE_FINANCE_SANDBOX_STK_SHORTCODE` and `UVSE_FINANCE_SANDBOX_STK_PASSKEY`.
- `UVSE_FINANCE_SANDBOX_CALLBACK_BASE_URL` for an HTTPS ingress restricted to
  the sandbox callback routes. Disable request-path logging on the ingress,
  since callback paths contain credentials. The API access log is disabled
  for this runtime.
- Newly generated `UVSE_FINANCE_SANDBOX_PROOF_ENCRYPTION_KEY` (base64url
  32 bytes), `UVSE_FINANCE_SANDBOX_PROOF_INTEGRITY_KEY` (64 hex characters),
  and `UVSE_FINANCE_SANDBOX_WALLET_PIN_PEPPERS` (JSON with a private `v1` value).
  Generate a distinct 32-byte base64url `UVSE_FINANCE_SANDBOX_PRIVATE_ASSET_ENCRYPTION_KEY`
  to exercise synthetic identity-document flows.
- For B2C tests only, add `UVSE_FINANCE_SANDBOX_B2C_INITIATOR`,
  `UVSE_FINANCE_SANDBOX_B2C_SECURITY_CREDENTIAL` and
  `UVSE_FINANCE_SANDBOX_B2C_SHORTCODE` from the sandbox provider account.

The fixture uses Africa/Nairobi and a KES 5,000 provider cap by default.
Use synthetic accounts and separate sandbox secrets. Keep the env file
private and use `config --quiet` to avoid printing credential values.

```bash
compose=(docker compose --env-file "$FINANCE_SANDBOX_ENV" \
  -f compose.local-prod.yaml -f compose.finance-sandbox.yaml)
"${compose[@]}" --profile application --profile migration config --quiet
"${compose[@]}" --profile application build api
"${compose[@]}" up --wait postgres redis
"${compose[@]}" --profile migration run -T --rm --no-deps migrate
"${compose[@]}" --profile application up --no-build --wait api
curl --fail http://127.0.0.1:8501/health/ready
```

To seed the sandbox roles, create a private local directory with mode 0700 and
set `UVSE_FINANCE_SANDBOX_STATE_DIR` to its absolute path in the sandbox env
file. With the sandbox databases migrated, run:

```bash
"${compose[@]}" --profile fixtures build seed
"${compose[@]}" --profile fixtures run -T --rm --no-deps --user "$(id -u):$(id -g)" seed
```

The opt-in fixture image has the test client dependencies. It receives database
and proof settings without provider keys and writes the synthetic login and
authenticator setup to its private `accounts.json`. It provisions member and
scoped organization wallets with synthetic funding, and appoints the three
Group executive offices through the Group Leader's normal Admin session. Keep the same private
state and keys when reusing the sandbox volume.

To run the database-only Finance jobs, start the opt-in worker after migration:

```bash
"${compose[@]}" --profile workers up -d --no-build worker
# Or run one batch and check each handler's exit status:
"${compose[@]}" --profile workers run -T --rm --no-deps worker \
  python -m uvse_api.api.journeys.finance_sandbox_worker --once
```

The worker uses the same image as the API. It runs request expiry,
contribution and CBO subscription scheduling, due notices, MGR payouts and
imported statement reconciliation in bounded batches. It has no Daraja
credentials or provider egress. Stop it with
`"${compose[@]}" --profile workers stop worker` before shutting down
PostgreSQL.

Health checks verify the local API, PostgreSQL and Redis. Provider acceptance
also requires exercising the payment, callback, resulting ledger entries
and reconciliation. Use the production Compose file alone for the empty
database rehearsal with providers disabled. When finished, stop the sandbox
with `"${compose[@]}" --profile application --profile migration --profile fixtures --profile workers down`
to preserve its dedicated volume.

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

The PostgreSQL fixtures create a migrated template per worker and clone a
disposable database per test. Use `uv run pytest -q -n 2` for bounded parallel
execution or omit `-n` for serial debugging.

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
alongside the unit suite. A separate CI matrix also runs the migration tests
and database-backed HTTP contract tests against PostgreSQL 16 and 17.

```bash
UVSE_TEST_DATABASE_URL='postgresql+psycopg://uvse_test_admin:temporary-local-only@127.0.0.1:5544/uvse_foundation_test' uv run pytest -q -m postgres
```

The PostgreSQL suite exercises real migration and storage behavior. To check a
local development database after applying migrations:

```bash
uv run alembic check
```

The API and Alembic accept `DATABASE_URL` or HCode's
`UVSE_RUNTIME_DATABASE_URL`. When both are set, `DATABASE_URL` takes precedence,
including when it is empty or invalid. Check `/health/ready` for database and
Redis connectivity and `/health/live` for process liveness. Check schema
migration state and worker operation separately before promoting a deployment.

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
