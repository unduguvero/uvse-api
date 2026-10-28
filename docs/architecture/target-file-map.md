# UVSE API — complete target file and folder map

**Status: architecture blueprint only.** This does not activate any business domain, create database models, or migrate Django data. Source inventory: undugufcms/main at f7a75894be4cee5af13aa905bd059ba791878ff3 (checked 2026-10-28). Existing uvse-api modules and the guarded Support category pilot remain as implemented.

## 1. Repository root and application shell

```text
uvse-api/
├── .github/
│   ├── workflows/
│   │   ├── ci.yml                  # lint, type check, unit and PostgreSQL tests
│   │   ├── migrations.yml          # proposed: disposable upgrade checks
│   │   ├── security.yml            # proposed: dependency, secret and policy checks
│   │   └── deploy.yml              # proposed; no deployment until release approved
│   └── CODEOWNERS                  # proposed domain owners
├── .env.example                    # names only; no real secrets
├── .gitignore
├── .python-version
├── pyproject.toml                  # uv/ruff/mypy/pytest/build tool config
├── uv.lock                         # generate + commit after initial successful uv lock
├── README.md
├── Dockerfile                      # proposed for deployment
├── compose.yaml                    # disposable local Postgres/Redis
├── alembic.ini
├── alembic/
│   ├── env.py                      # only models/tables owned by FastAPI
│   └── versions/                   # revisions added after approved table handover
├── docs/
│   ├── architecture/
│   │   ├── target-file-map.md      # THIS document
│   │   ├── legacy-to-domain-map.md
│   │   ├── planned-domains.json    # design-only machine-readable catalog
│   │   ├── domains.md              # existing high-level decisions
│   │   ├── dependencies.md         # proposed import boundaries
│   │   ├── api-audiences.md        # proposed client/admin/web/onboarding rules
│   │   └── decisions/             # proposed ADRs
│   ├── migration/
│   │   ├── blueprint.md
│   │   ├── inventory.csv
│   │   ├── support-category-pilot.md
│   │   ├── schema-ownership.md     # proposed Django ↔ Alembic matrix
│   │   └── cutover-checklists/     # proposed, one per capability
│   ├── operations/                 # proposed backup, restore, monitoring and runbooks
│   └── api/                        # proposed versioned OpenAPI contract snapshots
├── scripts/
│   ├── compare_support_categories.py  # existing internal test utility
│   ├── scaffold_domain.py         # proposed; explicitly names owned features
│   ├── scaffold_feature.py        # proposed; not a mass empty-file generator
│   ├── check_architecture.py      # proposed import boundary enforcement
│   ├── export_openapi.py          # proposed contract snapshot
│   └── seed_dev.py                # proposed disposable fixtures only
├── src/uvse_api/
│   ├── __init__.py
│   ├── main.py                     # FastAPI app factory and lifespan
│   ├── bootstrap.py                # proposed composition/DI registry
│   ├── api/
│   │   ├── __init__.py
│   │   ├── router.py               # existing versioned root APIRouter
│   │   ├── health.py               # existing liveness/readiness
│   │   ├── platform.py             # existing planned-domain catalog
│   │   ├── v1/
│   │   │   ├── public.py           # proposed public read-only endpoints
│   │   │   ├── client.py           # proposed member persona adapter
│   │   │   ├── admin.py            # proposed staff persona adapter
│   │   │   └── web.py              # proposed compatibility audience adapter
│   │   ├── onboarding.py           # proposed restricted onboarding routes
│   │   ├── legacy/
│   │   │   ├── routes.py           # proposed legacy URL mapping, no business logic
│   │   │   └── error_contracts.py  # proposed Django-Ninja error parity
│   │   ├── dependencies/
│   │   │   ├── actor.py            # proposed authenticated principal
│   │   │   ├── audience.py         # proposed server-derived audience
│   │   │   ├── authorize.py        # proposed permission and step-up checks
│   │   │   └── scope.py            # proposed resource/tenant scope
│   │   └── exception_handlers.py  # proposed error envelopes and redaction
│   ├── core/
│   │   ├── config.py
│   │   ├── lifespan.py             # proposed graceful engine/worker shutdown
│   │   ├── logging.py              # proposed redacted structured logs
│   │   ├── exceptions.py           # proposed technical exceptions only
│   │   └── observability.py        # proposed tracing and metrics
│   ├── domains/                    # see next section
│   ├── infrastructure/
│   │   ├── database/
│   │   │   ├── base.py             # existing shared DeclarativeBase
│   │   │   ├── session.py          # existing engine / request sessions
│   │   │   ├── registry.py         # proposed explicit model registrations
│   │   │   └── unit_of_work.py     # proposed transaction boundary
│   │   ├── cache/redis.py          # proposed cache adapter
│   │   ├── workers/
│   │   │   ├── celery_app.py       # existing worker factory
│   │   │   ├── queues.py           # proposed queue registry
│   │   │   └── scheduler.py        # proposed periodic tasks
│   │   ├── events/
│   │   │   ├── outbox.py           # proposed transactional outbox
│   │   │   ├── dispatcher.py       # proposed durable dispatch
│   │   │   └── inbox.py            # proposed consumer deduplication
│   │   ├── storage/                # proposed encrypted assets / object storage
│   │   ├── locks/                  # proposed concurrency primitives
│   │   ├── security/               # proposed cryptography/token validation adapters
│   │   └── geoip/                  # proposed licensed GeoIP lookups; no bundled stale MMDB
│   ├── integrations/               # external adapters, not business rules
│   │   ├── daraja/
│   │   ├── africastalking/
│   │   ├── resend/
│   │   ├── firebase/
│   │   ├── sanity/
│   │   └── email/
│   └── shared/
│       ├── contracts/             # tiny cross-domain interfaces
│       ├── events/                # versioned event envelope
│       ├── pagination.py
│       ├── identifiers.py
│       └── clock.py
└── tests/
    ├── conftest.py
    ├── unit/
    │   └── domains/              # mirrors domains/<domain>/<feature>
    ├── integration/
    │   ├── database/
    │   ├── domains/
    │   └── providers/
    ├── contracts/
    │   ├── legacy_openapi/
    │   ├── client/
    │   ├── admin/
    │   └── events/
    ├── security/
    │   ├── test_audience_isolation.py
    │   ├── test_cross_scope_denials.py
    │   ├── test_step_up.py
    │   └── test_idempotency.py
    ├── migrations/                # disposable upgrade + rollback rehearsals
    ├── architecture/              # cross-domain import restrictions
    └── e2e/                       # integration journeys, never production payments
```

Entries marked **existing** are present on the current feature branch; **proposed** entries are not implemented yet. The existence of a directory in the proposed tree is not approval to activate routes or migrate existing data.

## 2. Domain and submodule folders

The following is the COMPLETE **planned feature namespace**, not a requirement to create every leaf immediately. A domain begins with `__init__.py`, `router.py`, `contracts.py` (when it exposes stable cross-domain operations), and individual feature folders only when porting them. Every Python package directory that is created gets `__init__.py` as appropriate.

```text
src/uvse_api/domains/
├── __init__.py
├── registry.py                    # existing: all domains planned/inactive
│
├── iam/
│   ├── router.py                  # domain route composition
│   ├── contracts.py               # public identity / policy interface
│   ├── identities/                # CustomUser, identity lifecycle
│   ├── profiles/                  # personal data, contacts, kin, documents
│   ├── authentication/            # login, refresh, logout, password hash
│   ├── sessions/                  # session revocation and audience binding
│   ├── audiences/                 # client/admin/web/onboarding rules
│   ├── devices/                   # security device trust and challenges
│   ├── mfa/                       # TOTP/passkeys/recovery/step-up
│   ├── credentials/               # reset and password lifecycle
│   ├── roles/                     # role definitions and privileges
│   ├── policies/                  # enforcement and policy evaluation
│   ├── grants/                    # explicit platform admin grants
│   ├── invitations/               # invitation issuance / claim / revoke
│   ├── onboarding/                # identity enrollment / approval handoffs
│   └── account_lifecycle/         # deletion and export requests
│
├── organizations/
│   ├── router.py
│   ├── contracts.py
│   ├── foundation/                # singleton Foundation
│   ├── branches/
│   ├── cbos/
│   ├── groups/
│   ├── memberships/               # active/suspended/ended CBO affiliation
│   ├── approvals/                 # exactly scoped membership approval
│   ├── leadership/                # scope-bound staff assignments
│   ├── placement/                 # group placement and change requests
│   ├── contributions/             # organizational obligations, not ledger postings
│   ├── referrals/                 # eligible referral authorization/identity
│   └── documents/                 # entity documents and banking info
│
├── finance/
│   ├── router.py
│   ├── contracts.py
│   ├── wallets/                   # wallets and managed wallet policies
│   ├── wallet_security/           # wallet-specific PIN and recovery
│   ├── ledger/                    # postings, movements, immutable journals
│   ├── transactions/              # transaction lifecycle and records
│   ├── transfers/                 # wallet-to-wallet operations
│   ├── deposits/                  # personal wallet top-ups
│   ├── registration_fees/         # KES 600 and conditional referral commission
│   ├── payment_intents/           # Daraja intent and provider evidence
│   ├── withdrawals/               # reservation, dispatch, completion
│   ├── reversals/                 # corrections as compensating entries
│   ├── savings/                   # savings accounts, balances, history
│   ├── fixed_deposits/
│   ├── shares/                     # shareholding
│   ├── loans/                     # applications and disbursements
│   ├── loan_repayments/           # installment and allocation rules
│   ├── merry_go_round/            # MGR cycles, rules, contributions, payouts
│   ├── reconciliation/            # ledger and provider reconciliation
│   └── reports/                   # financial statements/read models
│
├── notifications/
│   ├── router.py
│   ├── contracts.py
│   ├── inbox/                     # personal notification inbox / read receipts
│   ├── preferences/               # per-category and channel opt-ins
│   ├── templates/                 # safe message rendering
│   ├── recipients/                # scoped recipient resolution
│   ├── installations/             # push token per app/device installation
│   ├── delivery/                  # dispatch, retries, attempts, receipts
│   ├── subscriptions/             # event subscriptions
│   ├── broadcasts/                # approved operator broadcasts
│   └── realtime/                  # optional SSE/WS unread/event delivery
│
├── communications/
│   ├── router.py
│   ├── contracts.py
│   ├── announcements/
│   ├── meetings/                  # attendance and RSVP
│   ├── messages/                  # direct messaging and threads
│   └── attachments/               # access-scoped message attachments
│
├── support/
│   ├── router.py
│   ├── contracts.py
│   ├── categories/                # existing internal shadow-read pilot
│   ├── tickets/
│   ├── replies/                   # internal notes distinct from public replies
│   ├── assignments/
│   ├── sla/
│   ├── escalations/
│   ├── templates/
│   ├── feedback/                  # surveys and satisfaction
│   └── reporting/
│
├── analytics/
│   ├── router.py
│   ├── contracts.py
│   ├── dashboards/                # role-scoped operational metrics
│   ├── registrations/
│   ├── security_activity/         # sensitive login/audit derived views
│   ├── organization_metrics/
│   ├── finance_metrics/           # read projections, not ledger owner
│   ├── support_metrics/
│   └── exports/
│
├── compliance/                    # PROPOSED additional domain boundary
│   ├── router.py
│   ├── contracts.py
│   ├── legal_documents/           # approved versioned Terms/Privacy
│   ├── consent/                   # consent proof, revocation, versions
│   ├── certificates/              # signed onboarding evidence
│   ├── retention/                 # policy-driven retention/legal hold
│   └── privacy/                   # redaction, deletion/pseudonymization policy
│
└── audit/                         # PROPOSED additional domain boundary
    ├── router.py
    ├── contracts.py
    ├── records/                   # append-only security/business audit record
    ├── exports/                   # signed/redacted exports
    └── verification/              # integrity and audit proof checks
```

**Important:** `compliance` and `audit` are *proposed* decompositions of existing Django capabilities (`users/consent.py`, `users/legal_documents.py`, `users/account_deletion.py`, `core/*`, audit models). They are **not currently active** in `domains/registry.py`. Their exact ownership is subject to design approval; do not introduce a duplicate consent writer.

## 3. Exactly which files a feature needs

```text
domains/<domain>/<feature>/
├── __init__.py          # REQUIRED when folder is created as a Python package
├── schemas.py           # REQUIRED for a feature exposing request/response models
├── service.py           # REQUIRED for nontrivial business use cases
├── repository.py        # REQUIRED when the feature owns persistence operations
├── models.py            # REQUIRED only for FastAPI-owned SQLAlchemy tables
├── router.py            # REQUIRED only for a public HTTP feature
├── contracts.py         # OPTIONAL cross-domain typed service interface
├── policies.py          # OPTIONAL feature-specific authorization decisions
├── events.py            # OPTIONAL versioned domain events
├── handlers.py          # OPTIONAL event handlers
├── tasks.py             # OPTIONAL idempotent Celery jobs
├── workflows.py         # OPTIONAL multi-step orchestration
├── rules.py             # OPTIONAL pure business logic/invariants
├── validators.py        # OPTIONAL complex domain-specific validation
└── exceptions.py        # OPTIONAL domain-specific failures

tests/unit/domains/<domain>/<feature>/
├── test_service.py      # whenever service exists
├── test_rules.py        # whenever rule module exists
└── test_policies.py     # whenever authorization exists

tests/integration/domains/<domain>/<feature>/
├── test_repository.py   # DB-owned feature
├── test_api.py          # HTTP feature
└── test_events.py       # event consumers / outbox

tests/contracts/<domain>/
└── test_<feature>_compatibility.py   # for migrated legacy operations
```

The **mandatory** checklist is conditional on feature purpose, not an instruction to add empty `models.py`, `router.py`, `tasks.py`, and `repository.py` to every directory. Pure business rules can be tested without database access. Existing Django tables are read via dedicated adapters without claiming them as Alembic-owned models.

## 4. Per-domain special files beyond the default pattern

| Feature | Special files when implemented | Reason |
| --- | --- | --- |
| IAM/authentication | `passwords.py`, `tokens.py`, `challenges.py` | hash verification, aud-scoped tokens and MFA |
| IAM/policies | `evaluator.py`, `conditions.py` | explicit decision and scope inputs |
| IAM/onboarding | `workflow.py`, `state_machine.py` | invitation → verification → approval |
| Organizations/memberships | `lifecycle.py`, `invariants.py` | active/suspended/ended transitions |
| Finance/ledger | `posting.py`, `journal.py`, `invariants.py` | atomic, balanced, auditable entries |
| Finance/payment_intents | `state_machine.py`, `provider_events.py` | replay/timeout/late provider event handling |
| Finance/loans | `schedules.py`, `allocations.py` | deterministic repayment math |
| Finance/merry_go_round | `cycles.py`, `rules.py`, `settlement.py` | membership, 50/25/25, payouts |
| Notifications/delivery | `dispatcher.py`, `receipts.py`, `tasks.py` | reliable multichannel delivery |
| Notifications/templates | `renderer.py`, `sanitizer.py` | escape untrusted content; protect PII |
| Support/sla | `clock.py`, `deadlines.py` | SLA deadlines and time zones |
| Analytics/exports | `jobs.py`, `redaction.py` | scoped batch reports |
| Compliance/certificates | `signing.py`, `storage.py` | encrypted signed onboarding evidence |
| Audit/verification | `integrity.py`, `hash_chain.py` (if needed) | append-only integrity verification |

## 5. How four applications consume the same backend

```text
uvse-web/apps/admin       → API admin adapter → IAM policy → domain services
uvse-web/apps/client      → API client adapter → IAM policy → domain services
dedicated Admin Android   → API admin adapter → IAM policy → domain services
dedicated Client Android  → API client adapter → IAM policy → domain services
uvse-web/apps/studio      → Sanity (content)   → approved backend adapter
```

The legacy Django API currently has `/api/client/*`, `/api/admin/*`, `/api/users/*`, `/api/finance/*`, `/api/wallets/*`, `/api/org/*` and other namespaces. Preserve them through gateway/compatibility adapters during migration; don't force a silent reversion to `/api/v1` or merge the four approved audience contexts. UI app separation is **not** sufficient authorization.

## 6. Module registry and Alembic rules

- The domain catalog describes **available/planned** capabilities; loading a module must not automatically enable routes, jobs or payment providers.
- A feature becomes active only when its security, contract, database ownership, operational and negative tests pass. Active modules register routers explicitly.
- Register SQLAlchemy metadata for **FastAPI-owned** models only. A legacy read adapter can query Django tables through a SELECT-only role without creating a competing SQLAlchemy migration.
- Background task autodiscovery should use an explicit task registry; don't start all domain workers simply by importing every module.
- Keep a single database transaction / unit of work per business command where needed; use the outbox for external effects and idempotent receivers for delivery.
- No unconditional auto-scaffolding of dozens of business features during the initial migration; they are an implementation roadmap.
