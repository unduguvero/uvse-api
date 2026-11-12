# Finance domain architecture

**Status:** implementation baseline for Phase 2, 2026-11-12

## Ownership and approaches

`uvse-api` owns Finance persistence and accounting truth. Client/Admin apps consume audience-specific read contracts. Organization and IAM authorization are consumed through their public contracts; Finance must not import their private ORM models. Existing audit and outbox writes share the caller's transaction.

The master design permits either constrained PostgreSQL `NUMERIC`/`Decimal` or integer minor units. This implementation chooses signed 64-bit KES cents: it makes journal conservation exact and avoids binary floating point. Database and Python use integer minor units; JSON exposes decimal strings so JavaScript clients retain exact values beyond the safe integer range. Public monetary values include `currency: "KES"` and fields such as `amount_minor: "12500"`.

Wallet balances are transactionally maintained projections derived from immutable journal entries. A reconciliation verifier recomputes wallet liability balances from the journal and reports mismatches; projections are never accounting authority. Holds reduce available value without changing posted value and must not permit total active holds above posted wallet liability.

The ledger uses double-entry accounts. A wallet maps to one KES liability account. A transfer or settlement must post one source-keyed batch with equal total debits and credits. Posted batches and entries are append-only; correction uses a future compensating batch. Finance Phase 2 creates no payment provider intents and enables no transfer/withdrawal command.

## Phase 2 data

- Wallet: owner kind/id, purpose, KES, active/frozen/closed state, version, liability account.
- Ledger account: stable account code, type, normal side, KES, active state; system clearing accounts are explicit.
- Journal batch: unique operation source, audit link, state and posting time.
- Journal entry: batch, account, positive integer minor units, debit/credit side; no updates/deletes after posting.
- Wallet balance: posted amount and version, maintained under wallet lock in the same transaction as a batch.
- Hold: wallet, operation source, positive amount, state, expiry and lifecycle timestamps.
- Reconciliation finding: expected/observed posted or held value, safe code, state and detection time; no auto-repair.

## Constraints

- Currency is KES only and all amounts are positive signed-64-bit minor units; zero-value lines are invalid.
- A posted batch has at least two entries, only one currency, and exact debit/credit equality.
- Each operation source posts at most once. Repeating the same source and fingerprint returns the existing batch; different content conflicts.
- Available funds are `posted_minor - active_hold_minor` and cannot be negative. Balance and hold mutations lock the wallet row.
- Finance tables are explicitly registered in `ownership.json`; Alembic migrations are hand-reviewed and tested on disposable PostgreSQL.
- Phase 2 read APIs return only the current Client's personal wallet or an Admin wallet inside an authorized current/descendant CBO or Group scope. No list-by-client-supplied-owner capability is permitted.
- Finance reads provide 30-day inflow/outflow totals, a bounded source-operation search, debit/credit filters and cursor-paginated statement rows. Transaction detail controls only reveal fields already returned for the authorized wallet.

## Not in this phase

Authorization for moving money, identity linking, fee/approval policy, transfers, withdrawals, M-Pesa, contributions, MGR, savings, loans, interest, FX and live rails are later gates. Financial action controls remain disabled until a matching server command exists. Investment products, savings, loans and merry-go-round belong in Grow, not Finance.
