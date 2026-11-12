# Finance Phase 2: KES ledger and wallet read foundation

> **Implementation checklist:** work in order, keep each item checked only after tests and source review pass.

**Goal:** Add an auditable KES double-entry ledger, wallet projections, holds and reconciliation base, then expose real read-only Finance overviews for Client/Admin.

**Architecture:** Follow `docs/architecture/FINANCE_DOMAIN_ARCHITECTURE.md`; domain boundaries from the master prompt remain mandatory. Source-keyed postings are atomic and idempotent. No money-moving command is added in Phase 2.

## Task 1 — Exact KES minor units

- [x] Add failing tests for parse/format boundaries, malformed decimals, float rejection and signed-64-bit overflow.
- [x] Implement strict money parse/format helpers using integers only.

## Task 2 — Ledger and wallet persistence

- [x] Add tests for balanced debit/credit posting, source idempotency/conflict, projection changes and append-only posted entries.
- [x] Add Finance account, journal batch/entry, wallet, balance, hold and reconciliation models.
- [x] Implement atomic journal posting with deterministic row-lock order and wallet projection updates.
- [x] Register models, ownership and explicit migration; test metadata drift, constraints and concurrent hold limits on disposable PostgreSQL.

## Task 3 — Wallet provisioning and read contracts

- [x] Add idempotent personal and authorized organization wallet provisioning; only eligible KES wallet owners are accepted.
- [x] Add Client self-wallet read and Admin assigned/authorized-descendant CBO/Group wallet reads through the public organization authority.
- [x] Add statement/history projections, 30-day in/out metrics, source search, direction filters, cursor pagination and no client-supplied owner identity.
- [x] Verify cross-audience and wrong-CBO scope denial with HTTP negative tests.

## Task 4 — Finance overview consumers

- [x] Export authoritative OpenAPI from FastAPI and regenerate mobile types.
- [x] Replace unavailable overview with API-backed balances, metrics, transaction search/filter/detail; keep transfers, deposits and withdrawals disabled until their later phases.
- [x] Cover Client/Admin protected routes and mobile loading, empty and error states.

## Task 5 — Verification and phase gate

- [ ] Run API required checks, PostgreSQL migration/invariant suite and full warning-strict tests.
- [ ] Run mobile contract, lint, typecheck, test and build checks; native verification when device is attached.
- [ ] Update graph, review security-sensitive changes and update progress/traceability.
- [ ] Commit and push only this verified phase to `feat/finance-audit-notifications`; do not merge or enable live rails.
