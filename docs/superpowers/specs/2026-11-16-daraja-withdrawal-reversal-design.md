# Daraja Withdrawal Reversal Design

**Status:** Draft for approval
**Scope:** FastAPI-owned M-Pesa Daraja B2C reversal for a member's own settled personal-wallet withdrawal.

## Goal

Let a member request reversal of a completed withdrawal sent to a phone number, and restore the wallet only when a valid Daraja result callback confirms the full reversal.

## Current implementation

`FinancePayoutIntent` tracks one-shot B2C dispatch and successful provider callbacks; `FinanceStatusQuery` supports asynchronous transaction-status reconciliation. There is no reversal request, callback, persistence model, or member UI. Successful withdrawal settlement debits the member by `FinanceRequest.total_debit_minor`, credits B2C clearing by the payout principal, and credits the fee-income account by the UVSE withdrawal fee.

## Confirmed product decisions

- Only the member who owns a settled personal-wallet withdrawal may request its reversal.
- Reversal is full-amount only. The member cannot choose a partial amount.
- A wallet credit is posted only after a correlated, successful Daraja reversal result callback.
- On success, restore the original full wallet debit, including the UVSE withdrawal fee. The original fee is reversed from fee income; the payout principal is reversed from B2C clearing.
- Preserve the original withdrawal and payout records. Record reversal as a separate, append-only lifecycle linked to them.

## Approaches considered

1. **Dedicated reversal intent linked to the payout (recommended).** Keeps the settled withdrawal immutable, provides independent idempotency/callback capability, and records provider ambiguity without altering the original payout state.
2. **Extend the payout intent.** Smaller schema change, but conflates successful withdrawal settlement with a later reversal and makes status and event history harder to reason about.
3. **Provider-only operations.** Avoids application changes, but cannot securely authorize the member, correlate callbacks, restore the ledger, or expose a reliable UI state.

## Proposed behavior

- Create one reversal intent per settled, personal Client withdrawal; require a business Client session and exact source-wallet ownership. Organization withdrawals, deposits, internal transfers, non-settled payouts, and already reversed payouts are ineligible.
- Require an idempotency key bound to the original payout. Replaying the same request returns its stored result; a different key cannot create a second reversal intent for that payout.
- Store a one-way callback-capability digest and encrypted token. Send Daraja `TransactionReversal` with the exact original receipt and principal amount. Do not retry a dispatch automatically after an ambiguous response.
- Keep the reversal `processing` until an exact callback correlation, original transaction receipt, full principal amount, and successful result code match. A timeout or mismatch remains `needs_reconciliation`; no wallet credit is made.
- On confirmed success, atomically append a compensating ledger journal restoring the original total debit, append audit, enqueue the member's in-app/email notice, and mark the reversal settled. Duplicate callbacks are idempotent. Rejected/failed provider results do not change the wallet.
- Do not store callback body text or expose phone numbers, callback capabilities, or provider credentials in audit, notification, error, or log data.
- Client Finance transaction details show a reversal action only for an eligible withdrawal and present the current reversal state. Admin visibility remains limited to existing authorized finance scopes.

## Verification contract

Tests cover provider payload shape; callback token secrecy; owner/session/settled-state denials; organization-payout denial; replay and concurrent creation; callback correlation, amount, receipt, duplicate, timeout and failure cases; exact full-debit journal reversal including fee income; audit/inbox/email transactionality; and migration ownership/metadata drift. A live sandbox reversal is reported separately from mocked provider tests and is attempted only against a seeded test withdrawal sent to the user's supplied Daraja sandbox test phone.

## Implementation choices left to the builder

- Use a new Finance-owned `uvse_finance_payout_reversal` table with a restrictive FK to the original payout intent, uniqueness per payout, one-shot dispatch state, callback capability digest, provider correlation IDs, and audit/journal references.
- Add a dedicated Daraja reversal adapter and callback event kind. Reuse the existing sandbox-only OAuth transport and provider-status primitives where their contracts fit.
- Add an idempotent FastAPI route and Client Finance transaction-detail action; regenerate the mobile OpenAPI contract.
- Add the migration and update Finance table ownership metadata explicitly.

## Non-goals

- Partial reversals, deposits or internal-ledger transfer reversals.
- Automatic resubmission of an ambiguous reversal request.
- Changing the existing withdrawal approval, fee, or payout rules.
- Treating a request acknowledgement, timeout, or transaction-status query for the original payout as proof that a reversal succeeded.
