# Expanded Internal Transfers Implementation Plan

## Scope and chosen approach

Implement the approved behavior in [Expanded Internal Transfers Design](../../architecture/expanded-internal-transfers.md). Keep existing one-destination quote/request flows stable. Add a Finance-owned batch aggregate for splits/bulk; share the existing wallet, authorization, hold, approval, journal, audit, inbox and idempotency services. Work in `uvse-api` first and update `uvse-mobile` API/screens after generated OpenAPI is correct. No payment-provider adapter is called by internal transfers.

## Task 1: Organization wallet eligibility and Branch wallets

1. Write tests that assert Branch wallet provisioning uses unique Branch owner/purpose keys, repeated provisioning is idempotent/audited, and CBO/Group behavior is unchanged.
2. Add the Branch wallet owner representation and scope contract through Organizations public authority; do not query private Organizations ORM tables from Finance.
3. Add migration and ownership manifest/model registry changes; verify fresh upgrade, `alembic check`, duplicate owner rejection and blocked deletion where ledger rows exist.
4. Add source authorization/approval mapping for Branch Admin and tests for wrong descendant/tenant denial.

## Task 2: Single-recipient member and organization transfers

1. Add failing API tests for same-CBO member-to-member, personal-to-Branch, organization-to-member, and allowed Branch/CBO/Group hierarchy transfers; include self, inactive, other-CBO and other-foundation denials.
2. Expand privacy-filtered Client recipient listing using active membership IDs and safe display names. No email/phone or other private profile fields.
3. Change quote validation to validate recipient membership/destination wallet against source and current session scope. Keep external operations limited to deposit/withdrawal.
4. Use source-side approval only for organization wallets; prove a destination has no approval state. Preserve the existing KES zero fee and source hold.
5. Update Client Finance recipient search/select/send flow and API contract tests.

## Task 3: Exact split allocation

1. Add pure red tests for explicit amount conservation, basis-point conservation, deterministic largest-remainder conversion, zero-minor legs, excessive precision and 2–100 leg validation.
2. Implement a pure allocator in `domains/finance/transfers/allocation.py`; use integer minor units and deterministic stable-key tie-breaking. No decimal float arithmetic.
3. Add property/boundary tests proving every accepted allocation sums exactly to the source total.

## Task 4: Batch persistence, quote, hold and approval

1. Add red HTTP/persistence tests for batch quote creation, immutable resolved legs, per-actor idempotency, source authorization, total hold, approval snapshot, one source-side decision, no destination approval and aggregate state transitions.
2. Add Finance-owned batch and leg models, migration and ownership checks. A batch has one source, one amount, one hold, one approval policy snapshot and a stable ordered set of destinations.
3. Add quote/request/status/receipt endpoints. Route all batch commands through existing transaction ownership and audit/outbox functions. Return conflict if any destination eligibility or policy changes before acceptance.
4. Post all journal legs in one transaction. A failure on any leg rolls back every leg and leaves no partial receipt. Prove zero fee and no provider invocation.
5. Add adversarial PostgreSQL tests for concurrent source reservations, duplicate callbacks/provider isolation, stale authority, rollback, retry and hold release.

## Task 5: Contributions, receipts and bulk screens

1. Add Client own-payment receipt/history response fields and tests that never expose another payer's rows; make Admin views aggregate by default and scoped.
2. Add Client/Admin API methods and generated OpenAPI/types; check generated contract diffs.
3. Add accessible Finance forms for member selection, destination wallet selection, split mode/amounts, review preview, pending approval status, cancellation where allowed and immutable receipt details.
4. Add Client/Admin navigation tests for success, validation, conflicts, permission denial, pending/empty/loading/error states, and assert the internal flow never calls M-Pesa endpoints.

## Task 6: Verify, review and release status

1. Run API lock, Ruff lint/format, strict mypy, Pyright, architecture checks, fresh PostgreSQL migration/metadata tests and full warning-strict suite.
2. Run mobile generated contract check, lint, typecheck, full Client/Admin/shared tests and Android builds.
3. Use Code Review Graph update, change detection, affected flow/test queries; review changed implementation and migrations directly due finance/security impact.
4. Verify Android Client member and Admin Branch/CBO flows on the Samsung without submitting a real provider transaction; capture private screenshots in `_local/evidence/screenshots/mobile`.
5. Keep Phase 7 and Phase 8 disabled until MGR fund segregation and legal/product reviews are approved. No merge, deploy or production money/email activation.

## Review focus

- Same-CBO recipient enumeration does not leak other CBO members or non-public profile data.
- Branch authorization resolves exact descendants and cannot authorize sibling branches.
- The one source hold covers the total batch; no successful leg can commit separately.
- Percentage rounding is deterministic, conserves amount exactly and cannot produce zero or negative legs.
- Idempotency payload conflict cannot replay a different batch, destination or allocation.
- Approval/self-approval/separation-of-duties checks apply to the batch total and every destination stays inside the source-allowed hierarchy.
- Internal transfer code cannot invoke M-Pesa deposit/payout adapters.
