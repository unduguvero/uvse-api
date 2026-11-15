# Branch Transfers and Contribution Reminders Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add zero-approval Branch Admin transfers through the existing Finance ledger, and contribution enrollment, per-member assignments, partial payments, deadline reminders, and safe legacy handling.

**Architecture:** Branch transfers use a separate Admin-audience command but persist in the existing FinanceQuote/FinanceRequest, hold, allocation, journal, audit, and notification path. Contribution subscriptions record invitation/request/approval state and assigned amounts; reminder schedule rows are durable and a bounded CLI worker enqueues in-app and email notices atomically.

**Tech Stack:** FastAPI, Pydantic v2, SQLAlchemy 2.x, Alembic, PostgreSQL, OpenAPI-generated TypeScript, Expo/React Native, pytest, Vitest/Jest.

**Spec:** `docs/superpowers/specs/2026-11-13-branch-transfers-contribution-reminders-design.md`

## Global Constraints

- All money remains integer KES minor units. Internal transfers never call Daraja.
- Branch source authority is the exact active Branch Admin assignment; Branch source approvals equal zero.
- Preserve Client member audience and Wallet PIN contracts. Branch Admin commands require recent Admin TOTP and idempotency.
- Every journal, hold, request, audit record, inbox notice and durable email enqueue for a command commits or rolls back together.
- New obligations require a timezone-aware deadline at 23:59:59 Africa/Nairobi for the selected calendar date. Historical obligations without subscriptions remain payable by the legacy aggregate rule and receive no per-member reminders.
- Approved subscriber amounts cannot exceed the obligation target. A member can pay in installments up to their assigned remainder; one request cannot send a contribution across multiple destinations.
- Member join request and invite acceptance do not activate payment access. An Admin approves and assigns an amount.
- A recurring reminder CLI must have a documented minute-based schedule. A standalone command is not considered active reminder delivery.
- Preserve existing uncommitted work; do not commit, push, merge, or deploy.

## Review Focus

- A Branch Admin submits another Branch's wallet ID, an out-of-subtree destination, a member from a sibling Branch, or an inactive assignment; deny before creating a hold or journal.
- A contribution quote contains multiple legs or routes its only leg to a different wallet; reject it without consuming the quote or creating a payment/journal.
- Two concurrent partial payments race against one member's assigned remainder or the total remainder; at most the valid serialized payments post, and neither member nor total can overpay.
- A member receives an invitation but has not accepted, or has only requested to join; they cannot contribute and receive no deadline reminder until Admin approval assigns an amount.
- An obligation is fully funded/cancelled or a member clears their assigned amount just before a reminder; no later notice is enqueued for that recipient.

---

### Task 1: Close split-to-contribution accounting gap

**Files:**
- Modify: `tests/test_signup_http.py`
- Modify: `src/uvse_api/api/journeys/finance_requests.py`

**Interfaces:**
- Consumes: `FinanceQuoteAllocation`, `ContributionObligation`, and existing `FinanceRequestCreate`.
- Produces: a request guard requiring a contribution payment to use exactly one allocation to the obligation wallet.

- [x] **Step 1: Write the failing regression test**

Add a PostgreSQL HTTP test that creates an internal split quote with the contribution organization wallet as one leg and another member/wallet as a second leg, then submits it with `contribution_obligation_id`. Assert a 409/422 response, quote/request/payment tables unchanged, and source/destination balances unchanged.

- [x] **Step 2: Run the test and confirm the accounting bug**

Run: `UVSE_TEST_DATABASE_URL='postgresql+psycopg://postgres@127.0.0.1:55434/uvse_foundation_test' uv run pytest -q tests/test_signup_http.py::<new_test_name>`

Expected: the test demonstrates the invalid request currently posts or counts the split as an obligation payment.

- [x] **Step 3: Add the minimal request guard**

In `finance_requests.py`, before creating a hold, reject any contribution quote whose allocation list is not exactly one leg, whose destination differs from the obligation organization wallet, or whose leg amount differs from the contribution amount.

- [x] **Step 4: Re-run the regression test**

Expected: rejection and no financial side effects.

### Task 2: Persist Branch requester authority, subscriptions and reminder schedule

**Files:**
- Modify: `src/uvse_api/domains/finance/requests/models.py`
- Modify: `src/uvse_api/domains/finance/contributions/models.py`
- Modify: `src/uvse_api/domains/notifications/contracts.py`
- Modify: `src/uvse_api/domains/notifications/inbox/models.py`
- Modify: `src/uvse_api/infrastructure/database/models.py`
- Modify: `src/uvse_api/infrastructure/database/ownership.json`
- Create: Alembic revisions after `0033_transfer_legs`
- Modify: `tests/test_database_ownership.py`
- Modify: `tests/test_foundation_migrations.py`

**Interfaces:**
- FinanceRequest requester origin is one of personal Client, CBO/Group executive Client, or exact Branch Admin.
- `ContributionSubscription` carries obligation, member, state, assigned amount, invitation/decision audit references and timestamps. States: `invited`, `requested`, `active`, `declined`, `cancelled`.
- `ContributionReminder` carries obligation, fixed stage seconds (259200, 86400, 21600, 3600), `scheduled_at`, state, and completion timestamp; unique `(obligation_id, lead_time_seconds)`.

- [x] **Step 1: Write failing model/ownership/migration tests**

Assert new table ownership, request-origin constraints, subscription state and amount constraints, reminder stage uniqueness, and migration upgrade/downgrade guard behavior.

- [x] **Step 2: Run tests and confirm expected schema failures**

Run: `UVSE_TEST_DATABASE_URL='postgresql+psycopg://postgres@127.0.0.1:55434/uvse_foundation_test' uv run pytest -q tests/test_database_ownership.py tests/test_foundation_migrations.py::<new_test_name>`

- [x] **Step 3: Add models, ownership, notice kinds and reviewed migrations**

Add request audience/assignment columns and replace the source-authority constraint with conditional personal, executive and Branch Admin rules. Add subscription/reminder tables and four reminder notice kinds plus invitation/request/decision notice kinds. Preserve existing rows with defaults/nullability appropriate to historical records.

- [x] **Step 4: Run migration and ownership tests**

Expected: clean upgrade, preserved existing data, constraints enforced, metadata ownership matches.

### Task 3: Add Branch Admin zero-approval Finance command

**Files:**
- Modify: `src/uvse_api/api/journeys/finance.py`
- Modify: `src/uvse_api/api/journeys/finance_requests.py`
- Modify: `src/uvse_api/api/journeys/transport.py`
- Modify: `src/uvse_api/domains/iam/policies/service.py`
- Modify: `src/uvse_api/domains/notifications/contracts.py`
- Modify: `tests/test_signup_http.py`
- Modify: `tests/test_organizations.py`

**Interfaces:**
- Admin destination read returns only active organization wallets and member IDs/names inside the selected Branch subtree.
- Admin transfer command accepts one destination or 2–100 unique exact-amount/basis-point legs, `source_wallet_id`, KES total and optional reason.
- Request origin stores Admin audience and the active Branch Admin assignment; it has zero required approvals and posts via shared source hold/journal functions.

- [x] **Step 1: Write failing Branch source and destination tests**

Cover exact assigned Branch source, descendant wallet and active-member destinations, sibling/other-Branch denial, stale/revoked assignment, wrong audience, missing recent TOTP, duplicate idempotency replay, exact/percentage allocations, zero approval decisions, one source debit and complete credits, audit and recipient notifications, and provider non-use.

- [x] **Step 2: Run new tests to confirm endpoint/authority is absent**

Run focused `tests/test_signup_http.py::<new_branch_test>` tests.

- [x] **Step 3: Implement Admin-specific source/destination contracts and command**

Use `workflow.actor(Audience.ADMIN, business=True)`, exact locked Branch Admin assignment, recent MFA and `execute_once`. Revalidate all hierarchy/member facts inside the transaction. Reuse FinanceQuote, FinanceRequest, holds, allocations and `_post_internal_transfer`; do not reuse the Client Wallet PIN route or provider calls.

- [x] **Step 4: Make requester notification audience-aware**

Store Client/Admin audience on the Finance request and deliver the completion receipt to the correct audience; destination member notices remain Client-only.

- [x] **Step 5: Run focused Branch transfer tests**

Expected: Branch Admin transfers post once with no approval row, and all wrong-scope variants leave no ledger side effects.

### Task 4: Add contribution enrollment and per-member assignment lifecycle

**Files:**
- Modify: `src/uvse_api/api/journeys/finance_contributions.py`
- Modify: `src/uvse_api/api/journeys/finance_requests.py`
- Modify: `src/uvse_api/domains/finance/contributions/models.py`
- Modify: `src/uvse_api/domains/notifications/contracts.py`
- Modify: `tests/test_signup_http.py`
- Modify: `tests/test_contributions_domain.py`

**Interfaces:**
- Client may request to join an open obligation; an invited Client may accept or decline.
- Admin may invite an active member in the exact obligation organization, list applications/invitations, approve with an assigned amount, reject, or cancel/change an assignment only before that member has paid.
- Member requests and invitation acceptance remain non-active until Admin approval.
- Admin assigned amounts sum to no more than target; Client sees only own assigned/paid/remaining numbers; Admin sees authorized subscriber detail.
- Existing open obligations with no subscription rows retain legacy aggregate payment behavior and show unsubscribed/legacy status; they do not emit individual reminders.

- [x] **Step 1: Add failing enrollment and privacy tests**

Test same-CBO/Group request, Admin invitation, member accept/decline, Admin approval and assignment, unauthorized scope rejection, duplicate enrollment, per-audience contract filtering, and legacy open-obligation payment compatibility.

- [x] **Step 2: Add failing member/aggregate partial-payment tests**

Test multiple partial installments, assigned remaining amount, obligation remaining amount, member overpayment, global overpayment, concurrent payment serialization and split contribution rejection without journal/payment.

- [x] **Step 3: Implement enrollment and Admin assignment commands**

Validate exact active membership for each member and current authorized Admin assignment for the organization. Audit each transition and enqueue matching in-app/email notification in the same command. Keep invitation and request state separate from approved payment eligibility.

- [x] **Step 4: Enforce assigned and global remaining amounts in contribution requests**

Lock obligation and active subscription rows; compute posted amount by `(obligation_id, payer_id)`; cap against both member assignment and global total. Preserve legacy aggregate behavior only when no subscription rows exist.

- [x] **Step 5: Add cancel-before-payment guard**

Admin can cancel only an open obligation with no ContributionPayment rows. Mark pending reminder rows skipped and append audit. Assignment changes after a member payment are rejected.

- [x] **Step 6: Run focused enrollment and installment tests**

Expected: only active approved subscribers can pay new obligations, while legacy obligations remain payable under their former rule.

### Task 5: Schedule and deliver contribution reminders

**Files:**
- Create: `src/uvse_api/api/journeys/finance_contribution_reminders.py`
- Create: `src/uvse_api/api/journeys/finance_contribution_reminders_cli.py`
- Modify: `src/uvse_api/domains/finance/contributions/models.py`
- Modify: `src/uvse_api/domains/notifications/contracts.py`
- Modify: `tests/test_signup_http.py` (uses the existing disposable PostgreSQL HTTP-journal fixture for end-to-end reminder assertions)
- Modify: `docs/implementation/FINANCE_OPERATIONS_AND_RELEASE.md`
- Modify: `Makefile` or an existing workspace task entry point if needed for local operation.

**Interfaces:**
- `dispatch_contribution_reminders(engine, protector, *, limit=50) -> int` processes a bounded batch using PostgreSQL database time and `FOR UPDATE SKIP LOCKED`.
- One reminder row represents one obligation/stage; sent/skipped/completed states are terminal and dedupe concurrent/repeated runs.
- Recipient selection includes only active, approved subscribers whose assigned amount exceeds their posted payments; identity status and membership scope are rechecked before enqueue.

- [x] **Step 1: Write reminder stage/recipient/idempotency tests**

Cover creation of all four stages, selective notification of approved active unpaid subscribers, exclusion after an assigned amount is cleared, duplicate and concurrent worker execution, and inbox/email enqueue plus schedule completion. The integration assertion lives in `test_group_transfer_request_holds_funds_and_group_leader_posts_once` because it already creates the Client/Admin, obligation, assigned subscribers, wallet payment and outbox fixtures through the real HTTP boundary. Explicit cancellation/late-deadline and injected rollback cases remain additional release-hardening coverage.

- [x] **Step 2: Implement schedule creation with obligation**

For each stage, store a due timestamp from the fixed UTC deadline. Stages already past at creation are marked skipped, not sent in a burst.

- [x] **Step 3: Implement bounded reminder dispatch**

Recheck obligation due/open/remaining and member subscription balance in the transaction. Enqueue fixed privacy-safe inbox and email events using the same audit resource, then mark schedule complete. Never send email inline.

- [x] **Step 4: Add recurring operations schedule**

Document an executable every-minute cron/systemd-compatible command with bounded logging/exit status and local invocation. State clearly that reminder timing depends on that worker being scheduled.

- [x] **Step 5: Run focused reminder tests**

Expected: one stage per eligible recipient at most, no reminders after individual or aggregate clearance, cancellation, or deadline.

### Task 6: Integrate Branch transfers and enrollment into mobile apps

**Files:**
- Modify: `uvse-mobile/packages/api/src/finance.ts`
- Modify: `uvse-mobile/packages/api/src/finance.test.ts`
- Regenerate: `uvse-mobile/packages/contracts/src/generated/openapi.ts` and `openapi.json`
- Modify: `uvse-mobile/packages/mobile-runtime/src/business-screens.tsx`
- Modify: `uvse-mobile/packages/mobile-runtime/test/business-navigation.tsx`
- Modify: `uvse-mobile/apps/admin/tests/business-navigation.test.tsx` and Client wrapper tests if needed

**Interfaces:**
- Admin Branch Finance screen loads Branch-scoped destination choices and submits a no-approval transfer with explicit confirmation and receipt/error state.
- Client Finance shows own subscription status and amounts, allows request-to-join or invited acceptance/decline, then partial payments only after Admin approval.
- Admin contribution UI creates deadline obligations, sends member invitations, approves/rejects join requests with assigned KES amount, and shows assigned/paid/remaining subscriber values.

- [x] **Step 1: Regenerate OpenAPI and add API adapter tests**

Cover new Admin transfer/destination endpoints, enrollment status transitions, subscriber summaries, and safe serialization.

- [x] **Step 2: Add mobile navigation and workflow tests**

Cover Branch source confirmation/no approval prompt, member request, invitation acceptance, Admin approval and amount assignment, and partial payment entry. Generic API error handling is exercised by existing screen tests; dedicated reminder-stage rendering and explicit legacy-obligation presentation assertions remain follow-up UI coverage.

- [x] **Step 3: Implement API adapters and Client/Admin UI using existing components**

Preserve Client/Admin audience separation and existing request/quote flows. Do not add Django calls or an alternate ledger client.

- [x] **Step 4: Run focused mobile tests**

Run API package tests and the Client/Admin `business-navigation.test.tsx` suites.

### Task 7: Full verification and documentation

**Files:**
- Modify: `docs/architecture/expanded-internal-transfers.md`
- Modify: `docs/implementation/finance-audit-notifications-progress.md`
- Modify: API operations runbook and mobile README where required

- [x] **Step 1: Run API checks**

Run `uv lock --check`, `uv run ruff check .`, `uv run ruff format --check .`, `uv run mypy src/`, `uv run pyright`, `uv run python scripts/check_architecture.py`, and guarded PostgreSQL `uv run pytest -q`.

- [x] **Step 2: Regenerate/check contracts and run mobile checks**

Run `pnpm contracts:check && pnpm lint && pnpm typecheck && pnpm test` in `uvse-mobile`.

- [x] **Step 3: Refresh Code Review Graph and inspect affected flows**

Update both API and mobile graphs, run change detection/affected flows, and read source/tests for high-risk finance paths.

- [x] **Step 4: Record limits and finish without external integration actions**

Update progress docs with exact test results, scheduler operation, remaining release gates, and whether a native device run occurred. Do not submit live Daraja transactions.

**Verification notes:** The final API run passed 852 tests with the guarded PostgreSQL URL and no skips. Mobile root checks completed successfully across all 16 Turbo tasks. Explicit reminder cancellation/late-deadline and injected rollback cases, dedicated reminder-notice screen presentation, and native-device acceptance remain release hardening; the scheduler is documented but not yet installed/monitored.
