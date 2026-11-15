# Contribution Programs, Grow and Merry-Go-Round Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use `superpowers:executing-plans` to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add member and organization contribution programs, recurring cycles, safeguarded Branch escrow, refunds/payouts and Group MGR, expose the journeys in Grow, and close source-backed audit/notification coverage gaps across the FastAPI API.

**Architecture:** Keep legacy `ContributionObligation` APIs compatible. Add independent program, cycle, participation, escrow-allocation, payout/refund and MGR-round aggregates, posting only through the Finance journal. Audit and in-app/email intent are written transactionally; a Markdown coverage tracker records domain action inventory, implementation status, tests and release blockers.

**Tech Stack:** FastAPI, Pydantic v2, SQLAlchemy 2.x, Alembic, PostgreSQL, existing Finance ledger/holds, audit/outbox/notification services, Expo/React Native shared runtime, generated OpenAPI contracts, Jest/Vitest and the connected Android test device.

**Spec:** `docs/superpowers/specs/2026-11-13-contribution-programs-growth-mgr-design.md`

## Global Constraints

- All amounts are KES integer minor units; internal payment, escrow, payout and refund flows never call Daraja.
- Escrow is a restricted Branch-custodied purpose ledger with program/cycle sub-ledgers; it is not a general Branch wallet or Admin personal wallet.
- Escrow release requires distinct Branch Admin custodian and goal-owning organization Admin approvals.
- Approved cancellation refunds each payer to the exact wallet used by the original payment; retries are idempotent.
- Admin invitation acceptance precedes Admin amount assignment; member-suggested invites go through scoped Admin review before they are issued.
- Client member and Admin personas remain separated; every write checks live audience, session, identity, assignment, hierarchy and program version.
- Every key state mutation writes allowlisted audit evidence and required in-app/email outbox intent in its caller transaction.
- No unreviewed migrations against production/historical databases; use guarded disposable PostgreSQL and FastAPI-owned migration ownership checks.
- New contribution actions live in Grow; Finance remains responsible for wallets, transfers, deposits, withdrawals and transaction history.
- Preserve all existing dirty work; do not add Django runtime compatibility, commit, push, merge or deploy.

## Review Focus

- A concurrent payment, cancel, refund, payout or second release approval must not overdraw escrow or duplicate a journal; test row locking, idempotency and rollback.
- A member/organization outside the exact program subtree must not discover or act on the program; test sibling, parent, wrong Branch and inactive assignment cases.
- Matched target growth must not erase already paid value or silently change obligations; test version conflicts and payment-before/after enrollment.
- A partially completed MGR round must not pay the next recipient; test underfunded due date, extension, cancellation/refunds and retry.
- Audit/notification failure or malicious/sensitive copy must not commit an unrecorded mutation or leak PII; test rollback, recipient isolation and safe templates.

---

### Task 1: Create the API event coverage tracker

**Files:**
- Create: `docs/implementation/CONTRIBUTION_GROW_AUDIT_PROGRESS.md`
- Inspect: `src/uvse_api/api/journeys/*.py`
- Inspect: `src/uvse_api/domains/{iam,organizations,finance,compliance,audit,notifications}/**/*.py`
- Test inventory references: existing domain/API tests under `tests/`

**Interfaces:**
- Produces one Markdown source of truth for feature status, API action/event coverage, backlog, decisions, E2E evidence, recommendations and blockers.

- [ ] **Step 1: Inventory mutation and sensitive-read actions**

Record each source-backed action by domain, actor/audience, API/service file, current audit action, notification kind/recipients, tests and gap. Distinguish successful mutations, denied mutations, sensitive reads, ordinary reads and transport-only retries.

- [ ] **Step 2: Record the program/MGR delivery backlog**

Add status rows for schema/escrow, personal goals, organization causes/welfare, participation/matching, reminders/extensions, closeout/refunds, recurrence, MGR, Grow Client/Admin, email/in-app events, test coverage and release controls. Carry user-approved decisions and mark remaining product/legal/operations blockers explicitly.

- [ ] **Step 3: Self-review against source**

For each row, verify current behavior in source and an existing test; label anything that remains inferred or unverified. Do not claim API-wide event coverage from call counts alone.

### Task 2: Close IAM and session audit/notification coverage gaps

**Files:**
- Modify as inventory requires: `src/uvse_api/domains/iam/**/service.py`
- Modify as inventory requires: `src/uvse_api/api/journeys/authentication_workflow.py`, `sessions.py`, `factor_recovery.py`, `completion.py`
- Test: focused IAM/session/security tests in `tests/test_*auth*`, `tests/test_*session*`, `tests/test_factor_recovery_http.py`
- Update: `docs/implementation/CONTRIBUTION_GROW_AUDIT_PROGRESS.md`

**Interfaces:**
- All identity/security mutations follow the existing caller transaction, `append_audit`, `NotificationEvent` and encrypted email outbox contracts.

- [ ] **Step 1: Add regression tests for uncovered sensitive actions**

Use the Task 1 inventory to select missing or inconsistent login/MFA/PIN/verification/recovery/session/workspace transitions. Assert actor/resource/outcome, in-app/email recipient and no secrets in details/copy.

- [ ] **Step 2: Implement only verified coverage gaps**

Preserve rate limits and credential response uniformity. Do not audit every refresh/read or email every login; use the approved severity/channel policy. Denied events never mutate credentials or sessions.

- [ ] **Step 3: Verify idempotency, rollback and audience isolation**

Run focused tests and record exact results plus deferred events in the tracker.

### Task 3: Close Organizations and Compliance event coverage gaps

**Files:**
- Modify as inventory requires: `src/uvse_api/domains/organizations/service.py`
- Modify as inventory requires: `src/uvse_api/domains/compliance/service.py`, `src/uvse_api/domains/compliance/kyc/service.py`
- Modify as inventory requires: `src/uvse_api/api/journeys/community.py`, `workspaces.py`, `kyc.py`
- Test: `tests/test_organizations.py`, `tests/test_organization_admin_http.py`, `tests/test_community_http.py`, `tests/test_foundation_migrations.py`, relevant KYC/legal tests
- Update: `docs/implementation/CONTRIBUTION_GROW_AUDIT_PROGRESS.md`

**Interfaces:**
- Notifications are delivered only to policy-selected affected parties; audit evidence never includes legal-document bodies or KYC bytes.

- [ ] **Step 1: Add regression tests for scoped lifecycle and privacy actions**

Cover organization create/update/archive, staff/membership/executive changes, consent/legal publication, KYC review and sensitive document access where the inventory finds missing evidence.

- [ ] **Step 2: Implement missing audit/outbox intents transactionally**

Reuse existing Organization and Compliance service writers. Preserve exact assignment scope, approval blockers and no-hard-delete semantics.

- [ ] **Step 3: Verify negative scope, private-read audit and rollback cases**

Record complete/gap status per action in the tracker.

### Task 4: Add Finance-owned program, cycle and escrow accounting schema

**Files:**
- Create: `src/uvse_api/domains/finance/contribution_programs/models.py`
- Create: `src/uvse_api/domains/finance/contribution_programs/service.py`
- Modify: `src/uvse_api/domains/finance/wallets/models.py` and `service.py` only for restricted escrow account support
- Modify: `src/uvse_api/infrastructure/database/models.py`, `ownership.json`
- Create: next sequential `alembic/versions/<revision>_contribution_programs.py`
- Test: `tests/test_contributions_domain.py`, `tests/test_database_ownership.py`, `tests/test_foundation_migrations.py`, new `tests/test_contribution_programs_http.py`

**Interfaces:**
- `ContributionProgram`, `ContributionCycle`, `ContributionParticipation`, idempotent `ContributionPaymentCommand`, immutable `ContributionPaymentAllocation`, restricted escrow reference, `ContributionPayout`, `ContributionRefund`, and MGR schedule/recipient records.
- Finance journal remains the only accounting authority; every allocation binds to the dedicated contribution command, payer, source wallet, restricted escrow account and audit record. Ordinary wallet-to-wallet `FinanceRequest` is not used to target escrow.

- [ ] **Step 1: Add failing ownership, constraint and lifecycle tests**

Assert KES-only positive amounts, valid state transitions, no duplicate cycle/order/refund/payout, parent/version FKs, escrow purpose restrictions, payer/source binding, and safe downgrade/re-upgrade on disposable PostgreSQL.

- [ ] **Step 2: Implement ORM models and explicit migration**

Register new models and manifest ownership deliberately. Keep escrow debits inaccessible to regular Finance requests.

- [ ] **Step 3: Add ledger service operations for collection, payout and refund**

Collection posts member source to the restricted escrow liability; payout posts escrow to the approved beneficiary; refund posts escrow back to the exact original source. Use caller-owned transactions, row locks and idempotency; write no provider request.

- [x] **Step 4: Verify core balance, same-key payment concurrency, reconciliation, and outbox rollback.** Remaining: concurrent payout/refund approvals and escrow transfer-route denial.

### Task 5: Implement goal proposals, approvals and participation

**Files:**
- Create: `src/uvse_api/api/journeys/finance_contribution_programs.py`
- Modify: `src/uvse_api/api/journeys/router.py`
- Modify: `src/uvse_api/domains/finance/contribution_programs/service.py`
- Modify: `src/uvse_api/domains/notifications/contracts.py`
- Test: `tests/test_contribution_programs_http.py`

**Interfaces:**
- Client: propose member goal, submit invite suggestion, list/accept/decline invitations, request participation, read own program/cycle and request extension/end.
- Admin: read scoped queues, approve/decline proposals, edit versioned terms, review member invite suggestions, issue invitations, accept child-organization invitations, approve/assign participants, and decide extension/end requests.
- Admin API decision checks exact CBO/Group/Branch scope and role-target matrix; Executive Client requests bind to the active appointment.

- [x] **Step 1: Test member proposal and exact Admin approval scope.** Current HTTP test covers member proposal, first-cycle approval, idempotent replay, conflict and audience separation. The Executive gate is implemented; its positive/negative HTTP cases remain.
- [ ] **Step 2: Test member-suggested invites and accept-before-assignment flow**
- [ ] **Step 3: Test fixed-total and matched-per-participant targets**
- [ ] **Step 4: Test version conflicts, descendant-org acceptance and denied sibling scope**
- [x] **Step 5: Implement the initial proposal, Admin first-cycle approval, payment and payout/refund API contracts.** Participation invitation/assignment/matching, versioned edits and extension/end transitions remain.
- [ ] **Step 6: Add transactional audit, in-app and email events for every transition**
- [ ] **Step 7: Verify tests, idempotent retries and failed-command rollback**

### Task 6: Implement partial payments, deadlines, extensions, release and refunds

**Files:**
- Create/modify: `src/uvse_api/api/journeys/finance_contribution_cycles.py`
- Modify: `src/uvse_api/api/journeys/finance_contribution_reminders.py`, `finance_contribution_reminders_cli.py`
- Modify: `src/uvse_api/domains/finance/contribution_programs/service.py`
- Modify: `src/uvse_api/domains/notifications/contracts.py`
- Create: `ops/systemd/uvse-contribution-reminders.service`, `ops/systemd/uvse-contribution-reminders.timer`
- Test: `tests/test_contribution_programs_http.py`, `tests/test_finance_contribution_reminders.py`
- Update: `docs/implementation/FINANCE_OPERATIONS_AND_RELEASE.md`

**Interfaces:**
- Member cycle payments use the personal wallet and one escrow allocation. Extension/end requests have explicit state/version. Separate Admin release approvals bind to Branch custodian and goal-owner organization Admin; no single actor can satisfy both.
- Payout and payer-specific refunds post through the Finance journal. Reminder delivery rechecks active participant, exact amount owed, cycle status and deadline in the claim transaction.

- [ ] **Step 1: Test partial payment, member/global amount limits and payer source capture**
- [ ] **Step 2: Test all reminder boundaries, paid-member exclusion and late/cancelled cycles**
- [ ] **Step 3: Test extension approval/decline, owner completion and early-end refund**
- [ ] **Step 4: Test dual release, distinct actors, exact recipient and duplicate approval**
- [ ] **Step 5: Test all-payer refunds, failed journal rollback and concurrent payout/refund**
- [ ] **Step 6: Implement worker/service/CLI and installable monitored scheduling artifacts**

Provide a oneshot unit and every-minute persistent timer. Keep credentials in a separately provisioned service environment file, route stdout/stderr to journald, bound each batch, prevent overlapping workers, and add operational checks/alerts for last successful run, timer liveness and repeated failures. Update the runbook with install/status/recovery commands. Do not enable against production or a real email/database environment without an explicitly identified target.
- [ ] **Step 7: Verify API integration suite against disposable PostgreSQL**

### Task 7: Add recurring program cycles

**Files:**
- Modify: `src/uvse_api/domains/finance/contribution_programs/models.py`, `service.py`
- Create/modify: `src/uvse_api/api/journeys/finance_contribution_cycles.py`
- Modify: worker/CLI scheduling and operations runbook
- Test: `tests/test_contribution_programs_http.py`, recurrence worker tests

**Interfaces:**
- Program recurrence creates a new independent cycle with its own target, due time, participant snapshot, reminders, escrow sub-ledger and closeout. A completed or failed cycle is immutable; no balance carries forward.

- [ ] **Step 1: Test weekly/monthly boundaries, missed worker run and duplicate cycle creation**
- [ ] **Step 2: Test carry-forward, opt-out and newly approved participation**
- [ ] **Step 3: Implement bounded recurrence scheduler with idempotent cycle creation**
- [ ] **Step 4: Verify no cycle starts before approval/reconciliation prerequisites**

### Task 8: Implement Group merry-go-round rounds

**Files:**
- Create: `src/uvse_api/domains/finance/merry_go_round/models.py`
- Create: `src/uvse_api/domains/finance/merry_go_round/service.py`
- Create: `src/uvse_api/api/journeys/finance_merry_go_round.py`
- Modify: `src/uvse_api/api/journeys/router.py`, notification contracts, model registry, ownership manifest, Alembic migration
- Test: `tests/test_merry_go_round_http.py`

**Interfaces:**
- Group Executive initiates; scoped Admin approves participant set, amount, cadence, order and terms. Every round has one immutable next recipient and a complete-funded-and-reconciled release gate. Restart is explicit after every participant receives one round.
- Branch custodian and Group/CBO goal-owning Admin approvals remain separate; no mid-round changes or external payment.

- [ ] **Step 1: Test round order, one payout, no early recipient and completed-rotation invariant**
- [ ] **Step 2: Test partial dues, extension, cancellation and payer-specific refunds**
- [ ] **Step 3: Test restart/stop, join/leave boundaries, concurrency and idempotency**
- [ ] **Step 4: Implement independent MGR aggregate and audited APIs**
- [ ] **Step 5: Keep MGR unavailable until all escrow/refund/reconciliation tests pass**

### Task 9: Build member and Admin Grow journeys

**Files:**
- Modify: `uvse-mobile/packages/api/src/finance.ts` or add focused `contributions.ts` and `merry-go-round.ts`
- Regenerate: `uvse-mobile/packages/contracts/openapi.json` and `packages/contracts/src/generated/openapi.ts`
- Modify: `uvse-mobile/packages/mobile-runtime/src/business-screens.tsx`, shared navigation and `grow` screen route
- Modify: `uvse-mobile/packages/mobile-runtime/test/business-navigation.tsx`
- Test: Client/Admin wrappers under `uvse-mobile/apps/{client,admin}/tests/`

**Interfaces:**
- Client Grow owns goal creation, participation/invitations, payment, deadline, extension/end, personal payout/refund state and MGR rounds.
- Admin Grow owns scoped proposal queues, goal versions, membership/child-org participation, contribution assignments, reconciliation and the independent release approval screen.
- Finance screens contain no contribution-program creation or MGR workflow.

- [ ] **Step 1: Regenerate OpenAPI and add failing API adapter tests**
- [ ] **Step 2: Add accessible Client/Admin journey tests for success, loading, errors and conflicts**
- [ ] **Step 3: Implement guided progress steps with review/confirm before submission**
- [ ] **Step 4: Add privacy-safe notification inbox presentation and exact audit/resource links**
- [ ] **Step 5: Verify both audiences, themes, error recovery and no Finance-route regression**

### Task 10: Complete API-wide audit and notification coverage

**Files:**
- Modify as evidenced: IAM, Organizations, Finance, Compliance and notification service/API files from Task 1
- Create: `tests/test_audit_notification_coverage.py`
- Update: `docs/implementation/CONTRIBUTION_GROW_AUDIT_PROGRESS.md`

**Interfaces:**
- The catalog has one row per consequential action, expected actor/resource/scope, audit action, recipient/channel policy, and named automated test. Sensitive reads are separately marked; ordinary reads remain silent.

- [ ] **Step 1: Convert the tracker inventory into a tested action catalog**
- [ ] **Step 2: Add missing audit and notification events by domain in separate reviewable batches**
- [ ] **Step 3: Test each mutation's success, denial/rollback, idempotency and recipient isolation**
- [ ] **Step 4: Test redaction, private KYC reads, welfare copy and no secrets in audit/email**
- [ ] **Step 5: Run the full API event coverage suite and update blockers**

### Task 11: E2E, device verification and release documentation

**Files:**
- Modify: `uvse-mobile/e2e/README.md`
- Create: sanitized native flows under `uvse-mobile/e2e/` using an installed supported runner
- Modify: reusable FastAPI E2E seed/verify scripts if needed
- Update: `docs/implementation/CONTRIBUTION_GROW_AUDIT_PROGRESS.md`, finance runbook and relevant READMEs

- [ ] **Step 1: Extend Greek-themed reusable disposable seed data for member, Executive, Admin, Branch custodian and program/MGR cases**
- [ ] **Step 2: Run backend E2E: proposal, approval, contributions, reminder, extension, release/refund, audit and notification delivery intents**
- [ ] **Step 3: Run Client/Admin device journeys on Samsung and capture sanitized light/dark Grow evidence**
- [ ] **Step 4: Run `pnpm contracts:check`, lint, typecheck, test and relevant Android build checks**
- [ ] **Step 5: Run API lock, Ruff, formatting, mypy, Pyright, architecture checks, PostgreSQL tests, migration drift and `git diff --check`**
- [ ] **Step 6: Record exact pass/fail/skipped results, scheduler installation/monitor evidence, security/legal blockers and no-go gates**

If no deployment host/environment file and alert destination are supplied, installable artifacts and monitoring instructions are complete, but service activation is explicitly blocked and must not be represented as installed.

## Execution order and independent review gates

Complete Tasks 1–3 as the cross-API event-coverage workstream. Complete Tasks 4–8 sequentially as the escrow/program/MGR API workstream; do not begin MGR activation before Task 6 release/refund invariants pass. Complete Task 9 only after API contracts stabilize. Task 10 must include both legacy API actions and new program actions. Task 11 is the final end-to-end gate. A failing migration/security/ledger review blocks later money-enabled UI and MGR activation.
