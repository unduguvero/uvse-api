# Independent database ownership and migrations

`uvse-api` exclusively owns its new PostgreSQL database and Alembic schema. Historical Django tables/databases remain untouched and are never runtime inputs. [ADR 001](../architecture/decisions-independent-platform.md) supersedes all former table-handover instructions.

Canonical manifest: `src/uvse_api/infrastructure/database/ownership.json`.

## Phase 1 schema

Alembic revision `0001_foundation` introduces only:

| Table | Meaning | Domain/infrastructure responsibility |
| --- | --- | --- |
| `uvse_audit_record` | durable business/security evidence | Audit owns event meaning/redaction; infrastructure stores atomically |
| `uvse_outbox` | durable asynchronous effect references | Transactional enqueue, leases/concurrent claiming, acknowledgement, retry/backoff and dead-letter primitives; provider dispatch/receipts/inbox remain later work |
| `uvse_idempotency_record` | command retry/conflict evidence | Command owner supplies identity/action/key and authoritative outcome |

These three Phase 1 records do not themselves implement identities or journeys. Phase 2 adds the owned tables below. Consent, invitations, profiles, PINs and onboarding activation remain later work. Email workers/providers, delivery callbacks and inbox/audit APIs are not implied by creating tables.

Audit has PostgreSQL append-only enforcement for UPDATE, DELETE and TRUNCATE. A privileged schema owner can change/drop DDL and therefore override triggers; runtime credentials must not possess schema-owner authority. This mechanism is not external tamper-proof storage.

## Phase 2 schema

Revision `0002_organization_identity` adds `uvse_identity`, `uvse_password_credential`,
`uvse_platform_grant`, `uvse_bootstrap_reservation`, `uvse_organization`,
`uvse_admin_assignment`, `uvse_membership` and `uvse_session`. It preserves existing
foundation data; tests check seeded 0001→head upgrade and metadata drift.

Hierarchy/role-kind and optional Group→CBO relations use explicit composite FKs
and CHECK constraints. Session authority bindings use composite user/authority FKs.
Partial unique indexes deduplicate current assignments/memberships; membership
NULL-group deduplication uses [NULLS NOT DISTINCT, introduced in PostgreSQL 15](https://www.postgresql.org/docs/release/15.0/). Local tests use 16.2;
CI is configured for 17.

Bootstrap reservation has a singleton key and UPDATE/DELETE/TRUNCATE rejection
triggers, so revocation cannot reopen bootstrap. Downgrade deliberately removes
Phase 2 state and those protections only on disposable test databases; it is not
a production recovery procedure. See [bootstrap operations](../operations/first-admin-bootstrap.md).

Audit and outbox data must exclude passwords, PINs/hashes, verification codes, TOTP seeds, recovery codes, invitation proofs, refresh/access tokens and KYC documents. Outbox payloads contain references; a future authorized delivery worker resolves the resources safely rather than retaining sensitive content in arbitrary payloads.

## Ownership rules

- A new table uses the `uvse_` prefix and must appear in `fastapi_owned_tables`; metadata must include only reviewed independent models.
- Register model imports deliberately in Alembic metadata. Autogeneration must not drop unmanaged tables.
- No `legacy_handoffs` or historical identifiers/schema mappings are accepted as a means to introduce Django dependence.
- Revision review and disposable PostgreSQL upgrade/downgrade tests are required. Do not run autogeneration, migrations or tests against historical or production databases.
- Handwritten migrations can still perform destructive operations. Metadata filtering does not replace source review or restricted database credentials.
- Each later domain adds its own reviewed models, constraints, policies, migration and concurrency tests. No model/table is activated by catalog or scaffold generation.

Phase 4 confirmation must atomically commit onboarding completion/activation with relevant audit/outbox/idempotency evidence. The Phase 1 foundation is necessary storage, not a completed transactional onboarding service.
