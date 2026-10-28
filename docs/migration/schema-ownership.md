# Database schema ownership and Alembic guard

**Current state:** Existing `undugufcms` owns all historical Django data tables. `uvse-api` owns **zero** business tables.

Canonical manifest: `src/uvse_api/infrastructure/database/ownership.json`.

## Alembic design

`alembic/env.py` reads the manifest and validates SQLAlchemy metadata before autogeneration. The `include_name` filter omits reflected database tables not explicitly approved for uvse-api, so it must not propose `DROP TABLE` for unmanaged Django tables.

A new UVSE-owned table must have an `uvse_` prefix and appear in `fastapi_owned_tables` only after business/schema review. For a former Django-owned table, create a `legacy_handoffs` entry with table, immutable source commit SHA, and approved migration reference; create SQLAlchemy models and migration scripts only after write ownership passes.

**Never** point an early revision, autogeneration, or integration test at production Django database credentials. Alembic `upgrade` can still execute handwritten destructive migration scripts; the metadata filter is **not** a substitute for code review, DB-role restrictions, backup/restore or deployment gatekeeping.

## Handover checklist

1. Inventory all Django model/table names, relations, constraints, indexes, triggers, sequences, and consumers.
2. Pin source commit and collect existing migration history and transactional invariants.
3. Produce and test an anonymized restored PostgreSQL copy.
4. Compare SQLAlchemy mappings exactly; add model imports intentionally in Alembic env.
5. Transfer exclusive write/migration ownership, and document rollback.
6. Update manifest and add reviewed Alembic revision in the same PR.
7. Verify upgrade/downgrade rehearsals, audit retention, idempotency and open transaction behavior.

No current FastAPI module has been approved for Django table handover.
