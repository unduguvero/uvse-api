# Undugu FCMS: Django to FastAPI migration blueprint

**Legacy:** [undugufcms](https://github.com/miannilisso/undugufcms) (Django).
**Target:** [uvse-api](https://github.com/miannilisso/uvse-api) (FastAPI).
**Web:** [uvse-web](https://github.com/miannilisso/uvse-web) (Admin/Client/Studio). Mobile apps remain separate.

Migration plan; not evidence of production parity or completed authentication/finance cutover.

## Inventory

See [inventory.csv](inventory.csv) for a 27-capability source-to-target map. Business domains are IAM, Organizations, Finance, Notifications, Communications, Support and Analytics.

## Core invariants

- Foundation → Branch → CBO → optional Group → Member; one Foundation, scoped and auditable membership approvals, history of CBO membership lifecycle.
- The same identity may be an eligible Member and a scoped staff operator; Admin/Client/Web/Onboarding are server-authorized audiences, not user-controlled role flags.
- Maintain finance posting invariants, provider-signed or independently verified events, exact money values, idempotency, recovery and reconciliation. Do not implement anonymous example finance CRUD.
- Preserve user legal/consent records and audited permission changes across releases.

## Progressive cutover

1. Freeze Django commit and collect models, route schemas, auth policies, database constraints, signals, tasks and test baselines for each operation.
2. Reproduce data shape and denial semantics with synthetic unit tests before testing anonymized Django database snapshots.
3. Keep Django the sole writer and migration owner of existing tables; FastAPI reads through explicit least-privilege connection until handover.
4. Validate contract, resource-scope policy, PostgreSQL parity, rollback and operational evidence before routing a single endpoint.
5. Transfer write/schema ownership exactly once and only after rehearsed migrations. Never let Django migrations and Alembic compete for a legacy table.
6. Leave sensitive authentication, lending, ledger and payment operations to later phases with additional acceptance gates.

## First pilot

[Support ticket categories](support-category-pilot.md) has an internal disabled-by-default FastAPI read-only adapter, a fixture-backed test suite, an opt-in PostgreSQL ACL test and a JSON comparison command. No Django auth/session compatibility or production traffic cutover is claimed. This pilot is a **shadow-read foundation only**.

## Release gates

All Django and FastAPI tests, schema and error-contract parity, strict cross-domain import rules, no overbroad permissions, provider callback replay tests, financial reconciliation, backup/restore and rollback must be separately verified. Historical Django test counts in legacy documentation are not current release evidence.

## IAM shadow authentication checkpoint

The [read-only IAM session adapter](iam-session-adapter.md) now contains policy and route-audience parity checks, a SELECT-only Django session reader, an injectable (and **not installed**) authenticated HTTP adapter, and denial tests for revoked, suspicious, expired, missing or mismatched sessions. The production key verifier and Django-equivalent audience eligibility implementation are **not complete**, and Django still owns refresh rotation, expiry state and activity writes. These tests do not authorize a login or client cutover.
