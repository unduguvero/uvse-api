# Daraja Withdrawal Reversal Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a member-owned full reversal flow for settled Daraja B2C withdrawals, restoring the original total wallet debit only after a correlated successful provider result.

**Architecture:** Keep the original `FinanceRequest` and `FinancePayoutIntent` immutable. Store one separate Finance reversal intent per settled personal payout, dispatch it once through Daraja's sandbox-only adapter, and settle it through a capability-protected result callback. A confirmed reversal posts a compensating journal for principal and fee in one transaction with audit and member notices.

**Tech Stack:** FastAPI, Pydantic v2, SQLAlchemy 2.x, Alembic, PostgreSQL, pytest, TypeScript/Expo, generated OpenAPI contracts.

**Spec:** `docs/superpowers/specs/2026-11-16-daraja-withdrawal-reversal-design.md` (approved).

## Global Constraints

- Only the owning Client member may request reversal of their own settled personal-wallet B2C withdrawal.
- A reversal covers the complete original payout; no partial reversal input is accepted.
- A wallet credit happens only after a correlated successful Daraja reversal result callback.
- Restore the original total wallet debit, including the UVSE fee, after provider confirmation.
- Every provider operation is sandbox-only in this phase; the base URL remains fixed to Safaricom's sandbox.
- Preserve transaction ownership, one-shot dispatch, callback capability secrecy, transaction-scoped idempotency, audit/outbox atomicity and fail-closed behavior.
- Reversal of deposits, internal transfers, organization withdrawals, or already reversed payouts is unsupported.
- Regenerate mobile OpenAPI artifacts with the repository command; do not hand-edit generated types.

## Review Focus

- An unrelated Client, Admin persona, or member from another workspace cannot reverse a payout.
- An accepted/pending/ambiguous withdrawal cannot be reversed; dispatch ambiguity cannot be retried automatically.
- Wrong receipt, amount, originator/conversation ID, duplicate receipt, callback token, or result code never credits a wallet.
- Concurrent duplicate requests and duplicate result callbacks create exactly one reversal intent and one compensating journal.
- Fee restoration debits fee income and principal restoration debits B2C clearing; the sum equals the original wallet debit.

---

### Task 1: Finance reversal persistence and migration

**Files:**

- Modify: `src/uvse_api/domains/finance/requests/models.py`
- Modify: `src/uvse_api/infrastructure/database/models.py`
- Modify: `src/uvse_api/infrastructure/database/ownership.json`
- Create: `alembic/versions/0043_finance_payout_reversals.py`
- Test: `tests/test_foundation_migrations.py`, `tests/test_database_ownership.py`

**Interfaces:**

- Produces `FinancePayoutReversalIntent` with restrictive FK to `FinancePayoutIntent`, unique payout ownership, KES principal/fee/total snapshots, callback capability ciphertext/digest, one-shot dispatch state, provider correlation/receipt fields, and created/settled audit and journal references.
- Adds a separate `FinancePayoutReversalEvent` table for deduplicated reversal callbacks, leaving payout/deposit event constraints unchanged.

- [ ] **Step 1: Add failing schema/ownership tests** for required constraints, FK, unique-per-payout, provider event linkage and event-kind extension.
- [ ] **Step 2: Run the focused tests** and confirm they fail because the reversal model/migration is absent.
- [ ] **Step 3: Add the mapped model and explicit migration** with reversible empty-schema downgrade and a refusal to discard persisted reversal history.
- [ ] **Step 4: Run migration, ownership, upgrade/downgrade/re-upgrade and metadata-drift tests** on disposable PostgreSQL.

### Task 2: Daraja reversal provider adapter

**Files:**

- Modify: `src/uvse_api/integrations/payments/providers.py`
- Modify: `tests/test_payment_providers.py`

**Interfaces:**

- Add `ReversalInstruction`, `ReversalAcceptance`, `ReversalProvider`, and `DarajaB2CPayoutProvider.initiate_reversal(instruction)` using the existing sandbox OAuth transport.
- The instruction carries reversal ID, original B2C receipt, exact principal amount in minor units and a per-reversal callback capability.

- [ ] **Step 1: Add failing adapter tests** for exact `TransactionReversal` payload, original transaction receipt, integer KES amount, callback URLs, sandbox base URL, missing receipt, unsupported amount and malformed acceptance.
- [ ] **Step 2: Run the new adapter tests** and confirm they fail before implementation.
- [ ] **Step 3: Implement bounded, redacted adapter behavior** using Safaricom's sandbox request shape from the supplied collection; retain the fixed sandbox endpoint.
- [ ] **Step 4: Run provider tests** and confirm existing B2C/STK contracts remain unchanged.

### Task 3: Authorized reversal request and dispatch

**Files:**

- Create: `src/uvse_api/api/journeys/finance_reversals.py`
- Modify: `src/uvse_api/api/router.py`
- Create: `src/uvse_api/api/journeys/finance_reversal_dispatch_cli.py`
- Modify: `pyproject.toml`
- Test: `tests/test_signup_http.py`

**Interfaces:**

- `POST /api/v1/client/finance/withdrawals/{request_id}/reversal` accepts an idempotency key and no amount, resolves the caller's business Client session and creates one reversal of the exact settled personal payout.
- `dispatch_next_reversal(sessions, provider, protector)` claims at most one dispatch attempt, calls the provider outside the database transaction, then persists acceptance or a safe ambiguous state.
- Add `uvse-dispatch-finance-reversals --limit N` with a maximum bounded batch size of 50.

- [ ] **Step 1: Add failing PostgreSQL HTTP tests** for owner-only access, audience/session purpose, settled personal payout requirement, no organization payout, uniqueness, idempotent replay, concurrency, audit and queued notices.
- [ ] **Step 2: Run the focused tests** and confirm the route and dispatcher are absent.
- [ ] **Step 3: Implement the command, durable intent, provider dispatch and audit/inbox/email request notice**; do not include phone numbers or capabilities in event data.
- [ ] **Step 4: Run the focused tests** and assert one dispatch attempt even after an ambiguous response.

### Task 4: Capability callback and compensating journal

**Files:**

- Modify: `src/uvse_api/api/journeys/payment_callbacks.py`
- Modify: `src/uvse_api/api/journeys/finance_payouts.py` only for shared parser helpers when source review proves reuse is safe
- Modify: `src/uvse_api/domains/finance/requests/models.py` if callback event fields need final adjustments
- Test: `tests/test_signup_http.py`

**Interfaces:**

- `POST /api/v1/integrations/payments/mpesa/reversal/callback/{callback_token}/{event_kind}` accepts only result/timeout callback kinds protected by the reversal capability digest.
- A correlated successful result writes one compensation journal: credit the original source wallet by original `total_debit_minor`, debit B2C clearing by principal, and debit withdrawal fee income by fee.

- [ ] **Step 1: Add failing callback tests** for bad capability, mismatch, failure, timeout, duplicate, receipt reuse, concurrency and successful principal-plus-fee restoration.
- [ ] **Step 2: Run the tests** and confirm no reversal callback can settle.
- [ ] **Step 3: Implement callback parsing, event digesting, audit, inbox/email notices and atomic ledger compensation**; keep raw callback payloads out of persistence/logging.
- [ ] **Step 4: Run all callback and ledger regressions** with PostgreSQL and fault-injected transaction rollback.

### Task 5: Client Finance action and generated contract

**Files:**

- Modify: `uvse-mobile/packages/api/src/finance.ts`
- Modify: `uvse-mobile/packages/api/src/finance.test.ts`
- Modify: `uvse-mobile/packages/contracts/openapi.json`
- Regenerate: `uvse-mobile/packages/contracts/src/generated/openapi.ts`
- Modify: Client Finance transaction detail component and navigation tests in `uvse-mobile/packages/mobile-runtime/`

**Interfaces:**

- Finance transaction details expose a reversal action only when the API says the current Client owns an eligible settled withdrawal.
- The action submits the stable idempotency key and shows pending, failed, reconciliation, or reversed state without claiming settlement on provider acceptance.

- [ ] **Step 1: Add failing API transport and Client UI tests** for eligibility, idempotency, pending state and failure/reconciliation state.
- [ ] **Step 2: Run focused mobile tests** and confirm they fail before the client action exists.
- [ ] **Step 3: Implement the typed API call and accessible transaction-detail action**, then regenerate contracts from the backend OpenAPI source.
- [ ] **Step 4: Run mobile contract, test, lint and typecheck commands**.

### Task 6: Live sandbox test, audit inventory and operations documentation

**Files:**

- Modify: `docs/implementation/audit-notification-catalog.json`
- Modify: `docs/implementation/CONTRIBUTION_GROW_AUDIT_PROGRESS.md`
- Modify: `_local/docs/implementation/finance-grow-daraja-release-checklist.md`
- Modify: `scripts/e2e/README.md` and scheduler deployment artifacts as needed

- [ ] **Step 1: Run the guarded local API with a callback-only HTTPS tunnel**, confirm only capability callback routes are publicly forwarded, and verify sandbox mode/config without printing secrets.
- [ ] **Step 2: Exercise STK deposit, B2C withdrawal, callback settlement and status-query reconciliation** on the local Greek fixture; capture sanitized IDs and provider results only.
- [ ] **Step 3: After a successful B2C test, submit one full reversal to the user-supplied sandbox phone**, verify callback correlation and exact wallet/fee ledger restoration; stop on any ambiguous provider state and reconcile before another request.
- [ ] **Step 4: Run the member-to-contribution-payment-to-dual-escrow-release mobile journey** on the connected Samsung using distinct Client, Group Leader and Branch Admin personas; capture both themes and audit/inbox evidence.
- [ ] **Step 5: Complete the action catalog's recipient/channel review by domain and record unresolved policies as blockers**, then run catalog conformance tests.
- [ ] **Step 6: Add installable reminder/recurrence systemd artifacts and a read-only health/backlog monitor. Do not activate a persistent timer until host, environment file and alert destination are explicitly configured.**
- [ ] **Step 7: Run the full API and mobile checks, migration drift, screenshot manifest validation, and `git diff --check`; record provider result and every unrun/failed scenario.**
