# Branch Transfers and Contribution Reminders Design

## Intent

Complete the authorized Branch-wallet internal-transfer path and contribution deadline notices while preserving the existing FastAPI-owned ledger, notification and migration boundaries.

## Goals

- A Branch Admin can transfer from only the exact Branch wallet in their active assignment, without a second approval.
- Branch transfers can target active members and organization wallets in that Branch's descendant subtree; bulk allocation follows the current 2–100 leg amount/percentage contract.
- Branch transfers use recent Admin TOTP, idempotency, an auditable Finance request, a source hold, and atomic journal posting. They never call Daraja.
- New contribution obligations require a deadline date. Members can continue making multiple partial KES payments until the target is met.
- Members can request to join a contribution; an Admin can also invite a member to join. An invited member accepts first, then an Admin approves the subscription and assigns an individual KES amount.
- Active subscription amounts cannot exceed the obligation target. Admins can invite/approve additional members while an unassigned amount remains.
- Subscribed members with an unpaid assigned balance receive in-app and email reminders 72 hours, 24 hours, 6 hours, and 1 hour before the deadline. A member who has paid their assigned amount receives no later reminder.
- Repeated or concurrent reminder worker runs do not duplicate a reminder stage; a fulfilled or cancelled obligation receives no later reminders.
- A contribution payment cannot attach a single obligation to a multi-destination transfer or count funds credited to another wallet as contribution.

## Non-goals

- No Foundation Admin authority is added to initiate or approve Branch transfers.
- No direct M-Pesa internal transfer or partial allocation settlement.
- No change to the existing Group/CBO executive approval rules or to withdrawal processing.

## Existing behavior and constraints

- Personal member payments to one CBO/Group obligation already use the transfer quote/request, source hold and journal; `ContributionPayment` records each posted installment and the obligation closes when its target is met.
- `due_at` exists but is optional and there is no reminder scheduler.
- Internal transfer allocations already have immutable quote/request legs and exact KES conservation.
- Current Branch Admin access is Admin-audience only. Client quote/request routes require a Client membership and cannot be reused for Branch Admins.
- Finance requests currently require executive appointments for organization sources and support CBO/Group source kinds. Branch transfers therefore need explicit requester audience and assignment ownership in the existing request record.
- Notification inbox and email notices can be enqueued transactionally from one audit record; operational workers use bounded CLI commands.

## Approaches considered

1. **Extend shared Finance request accounting with an Admin-only Branch source route (chosen).** Store the active Branch assignment and Admin audience on the request, require fresh TOTP and idempotency, set Branch approvals to zero, and reuse the existing hold, immutable allocation, journal, audit and receipt machinery. This keeps all internal money movement on one ledger path; it needs a reviewed migration and separate audience-aware request notices.
2. **Create a Branch-specific transfer aggregate and journal path.** This isolates Branch administration but duplicates money-movement, replay, hold and posting rules, increasing the chance that behavior differs from member and executive transfers. Rejected.

For reminders:

1. **Create durable rows for each deadline stage at obligation creation (chosen).** A bounded CLI worker claims due rows with `FOR UPDATE SKIP LOCKED`, checks current obligation balance/state and active membership, enqueues inbox and email notices in the same transaction, then marks the row complete/skipped. A unique obligation/stage key makes repeated execution safe.
2. **Derive reminder windows dynamically in each polling run.** This reduces schema changes but has no durable per-stage claim, making retries and worker overlap harder to prove. Rejected.

## Behavior and decisions

- Branch source operations are available only through the Admin audience and only when the selected active assignment is a Branch Admin assignment for the exact source Branch. A Branch wallet ID supplied without this assignment is denied.
- Destinations must be active member wallets whose active membership belongs to a CBO/Group descendant of that Branch, or active organization wallets in the same Branch subtree. Other Branches, sibling branches, foundations and unrelated organizations are denied.
- Branch source approval count is exactly zero; the request is created and posted atomically after recent Admin TOTP. The transfer still records an auditable Finance request and holds the source amount before journal posting within the same database transaction.
- Branch bulk transfers use the current Finance allocation contract: 2–100 unique legs, either exact amounts summing to the total or basis points summing to 10,000. One-leg transfers use the single-destination form.
- The Branch Admin is the only new source persona; Foundation Admin transfer authority is unchanged. The receiving member/organization does not approve receipt.
- New contribution requests require `due_at`. The Admin creates the obligation with its target/deadline, then can invite active members. Members can request to join. An invited member must accept; both accepted invitations and direct requests await Admin approval with an assigned amount. The total of approved assignments cannot exceed the obligation target. The mobile UI asks for a calendar date and converts it to 23:59:59 Africa/Nairobi for the API deadline; historical nullable rows remain valid and are not scheduled.
- The Client contribution response includes only that Client's assigned, paid and remaining amount; the Admin response includes each subscribed member's corresponding values. A Client must be able to see their own remaining amount before paying.
- Existing open obligations with no subscription rows remain payable under the existing aggregate rule and do not send per-member reminders. New obligations use subscriptions. This avoids stranding open balances during migration.
- Subscription states are `invited`, `requested`, `active`, `declined`, and `cancelled`. `active` requires an Admin-assigned amount. An Admin can change/cancel an assignment only before that member makes a payment; after a payment, the assigned amount is fixed to preserve payment history. A member request or acceptance never activates payment access without Admin approval.
- The reminder worker is intended to run once per minute. Its operations deliverable must include a concrete recurring invocation and runbook because the repository has no configured Celery beat scheduler. If it misses a stage but the obligation is still open and the deadline remains in the future, it sends that one stage immediately; stages already in the past at obligation creation are skipped rather than sent in a burst.
- Reminders go only to active Client members who were subscribed to the contribution and whose cumulative posted payments are below their assigned amount. The user clarified this audience on 2026-11-13. Notices use fixed privacy-safe copy and link to the obligation in-app; contact data is not included in notification payloads.
- A contribution payment quote must contain exactly one destination leg, for the obligation's organization wallet, and that leg's amount must not exceed either the member's remaining assigned amount or the obligation's remaining total. Split/bulk transfers cannot carry `contribution_obligation_id`.

## Persistence and contracts

- Add requester audience and active Admin assignment reference to Finance request ownership with constraints separating personal, executive and Branch Admin request origins.
- Add `uvse_finance_contribution_reminder` with obligation FK, fixed lead-time value, scheduled timestamp, pending/completed/skipped state, completion timestamp, and unique `(obligation_id, lead_time_seconds)`.
- Add `uvse_finance_contribution_subscription` with obligation FK, member identity FK, state, nullable assigned amount until approval, invitation/decision audit references, and a unique `(obligation_id, member_id)` constraint. The API locks this row while approving, changing, cancelling or calculating the member's remaining assigned balance.
- Add a new Alembic revision; register every new field/table in Finance metadata, the ownership manifest, migration checks and OpenAPI generation.
- Add an Admin Branch transfer route and destination-read contract. Existing Client routes and CBO/Group approval behavior stay compatible.
- Return a privacy-filtered Client subscription summary containing only the caller's assigned/paid/remaining amounts; return subscriber detail only to authorized Admin readers.
- Add Client request-to-join, invitation accept/decline, Admin invitation, subscription list and Admin approve/reject/assignment endpoints. Every transition is scoped to the active membership or authorized organization assignment, idempotent where it creates money-adjacent state, audited, and notifies affected parties through inbox and email.
- Add an Admin cancel-obligation command that succeeds only while no `ContributionPayment` exists, records audit, and marks pending reminder rows skipped.
- Add four fixed notification kinds for 72-hour, 24-hour, 6-hour and 1-hour contribution deadlines. The reminder CLI uses transactional audit, inbox and `SqlEmailQueue.enqueue_event_email` records.

## Security, accounting and reliability

- Revalidate active Branch assignment, source wallet ownership, active hierarchy and every destination inside the idempotent command transaction.
- Require fresh Admin TOTP; never require a Client Wallet PIN from an Admin identity.
- No split posts partially: one source debit, all destination credits, the source hold, Finance request state, audit and recipient notices share a transaction.
- Lock the contribution obligation before calculating remaining funds; serialize competing installments and close once the target is exactly reached. Reject overpayment and replay.
- Reminder claims use database time, row locks with `SKIP LOCKED`, a durable unique stage row, and an atomic completion state. Recheck open state, remaining amount, due time and active recipients before sending.
- Do not send reminder email inline; enqueue it through the existing email outbox so retries and delivery state remain separate from money settlement.

## Verification

- API tests: active Branch Admin success; wrong/sibling Branch denial; destination member and org subtree checks; stale assignment/TOTP failure; idempotency replay; exact amount and percentage batches; no approval decision; one balanced journal; no provider call; contribution split rejection without payment or journal; member join request, invite accept/decline, Admin approve/reject, assignment amount bounds, partial payment and overpay/concurrency; four reminder stages, missed-stage behavior, duplicate/concurrent runs, full/cancelled obligations, pending/declined/cleared member exclusion, and atomic email/inbox/audit scheduling.
- Migration tests: clean upgrade, downgrade data guard, ownership registration, and metadata drift.
- Mobile checks: Admin Branch transfer destination/amount entry, source scope display, loading/error/success receipt, contribution deadline and invite/approval/assigned-amount workflow; Client join request, invitation accept/decline, partial payment behavior, and reminder notice presentation.
- Run API guarded PostgreSQL suite and static checks, regenerate contracts, and run mobile contracts/lint/typecheck/tests. Device verification is a separate check and must be reported accurately.

## Implementation callouts

- The 23:59:59 Africa/Nairobi deadline interpretation and legacy-open-obligation behavior are implementation calls; the user confirmed member request or Admin invitation followed by member acceptance and Admin approval/amount assignment. Reminders are limited to approved subscribers with an unpaid assigned balance.
- Admin subscription amount changes/cancellation are allowed only before that member posts a payment; after payment, their assignment is immutable.
- A minute-based recurring CLI invocation must be documented and included in the operations deliverable for reminders to be timely; a CLI command without an operator schedule is not an active reminder service.
