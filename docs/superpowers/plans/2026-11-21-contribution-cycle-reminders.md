# Contribution Cycle Reminders Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Deliver durable, bounded 72h/24h/6h/1h reminders for active contribution-cycle participants who still owe an assigned amount.

**Architecture:** Add Finance-owned cycle reminder rows keyed to each enrolled member and the cycle deadline snapshot. The existing bounded worker discovers active non-MGR cycles with missing future stages, schedules them, then claims due rows with the cycle-first lock order and atomically appends audit, inbox and email intents. Keep existing legacy obligation reminders intact.

**Tech Stack:** Python 3.13, FastAPI domain routes, SQLAlchemy 2.x, Alembic, PostgreSQL, pytest, existing inbox/email queue.

**Spec:** `docs/superpowers/specs/2026-11-13-contribution-programs-growth-mgr-design.md` (ContributionReminder and notification requirements); `docs/implementation/CONTRIBUTION_GROW_AUDIT_PROGRESS.md` (F-08).

## Global Constraints

- Use only the guarded disposable PostgreSQL database for persistence tests; never use `scripts/e2e/README.md`'s reusable `uvse_e2e` database for pytest.
- Use database time, PostgreSQL `FOR UPDATE SKIP LOCKED`, and bounded batches; preserve the existing program → cycle → participant lock order.
- Notify only an active, currently assigned member with an active matching membership and a positive unpaid balance.
- Never initiate provider activity or change balances; reminders are inbox/email notices only.
- Keep MGR round due dates out of generic cycle reminders until their separate round-notice policy is defined.

## Review Focus

- Concurrent workers must complete one reminder row and emit one inbox/email pair — test competing dispatchers against the same due row.
- A deadline extension must leave old-snapshot rows harmless and create reminders for the new deadline — test both snapshots.
- A member who is inactive, opted out, fully paid, or no longer active in scope must receive no notice — test each condition.
- A cycle that is paused, expired, or otherwise not active must not send — test state gating and the before-start case.
- Reminder payloads must contain no email, phone, amount, or private KYC data — inspect persisted notice/audit/email payloads in tests.

---

### Task 1: Add cycle-scoped durable reminder persistence

**Files:**
- Modify: `src/uvse_api/domains/finance/contribution_programs/models.py`
- Modify: `src/uvse_api/infrastructure/database/models.py`
- Modify: `src/uvse_api/infrastructure/database/ownership.json`
- Create: `alembic/versions/0051_contribution_cycle_reminders.py`
- Test: `tests/test_contribution_programs_schema.py`
- Test: `tests/test_foundation_migrations.py`

**Interfaces:**
- Produce `ContributionCycleReminder` with `cycle_participation_id`, `due_at_snapshot`, `lead_time_seconds`, `scheduled_at`, `state`, `completed_at`, and `created_at`; derive the cycle through the referenced participation row.
- Enforce one reminder per enrolled cycle participant, deadline snapshot, and lead-time stage; only 259200, 86400, 21600, and 3600 seconds are valid.

- [x] Add failing metadata/constraint tests for the registered owned table and its unique stage key.
- [x] Run the focused tests and confirm the missing table/registration fails.
- [x] Add the model, ownership entry, and explicit Alembic create/drop operations; add no notification-kind constraint changes.
- [x] Run focused migration upgrade/downgrade and metadata drift tests on the guarded disposable PostgreSQL target.

### Task 2: Discover and schedule missing future cycle reminders

**Files:**
- Create: `src/uvse_api/api/journeys/finance_contribution_cycle_reminders.py`
- Test: `tests/test_contribution_cycle_reminders.py`

**Interfaces:**
- Produce `schedule_missing_contribution_cycle_reminders(session, *, now, limit) -> int`.
- Select active non-MGR cycles with enrolled member participations missing at least one future stage for the current `due_at`; schedule at most `limit` cycles per run, using the program → cycle → participant lock order.

- [x] Add failing tests proving an active cycle schedules only future stages for enrolled member participants, adds rows for a newly assigned participant, and uses a new deadline snapshot after extension.
- [x] Implement bounded missing-stage discovery so cycles already scheduled are skipped on later runs and larger backlogs progress over successive batches.
- [x] Run the focused guarded PostgreSQL scheduler tests.

### Task 3: Dispatch cycle reminders and surface due backlog

**Files:**
- Modify: `src/uvse_api/api/journeys/finance_contribution_cycle_reminders.py`
- Modify: `src/uvse_api/api/journeys/finance_contribution_reminders_cli.py`
- Modify: `src/uvse_api/infrastructure/workers/monitoring.py`
- Modify: `docs/implementation/audit-notification-catalog.json`
- Test: `tests/test_contribution_cycle_reminders.py`
- Test: `tests/test_contribution_programs_schema.py`
- Test: `tests/test_foundation_migrations.py`
- Test: `tests/test_audit_notification_coverage.py`

**Interfaces:**
- Produce `dispatch_contribution_cycle_reminders(engine, protector, *, limit=50) -> int`.
- Invoke the scheduler and the cycle dispatcher from the existing CLI, alongside the legacy obligation dispatcher.

- [x] Add failing tests for active-member unpaid delivery, full-payment/opt-out/inactive suppression, stale deadline snapshots, and paused/expired cycle suppression.
- [x] Add a failing two-worker race test proving one stage yields at most one audit, inbox notice, and email intent.
- [x] Implement cycle-first and participant-second locking, per-member net-paid checks, safe existing notice kinds, and transactional queue writes.
- [x] Extend read-only backlog monitoring to count due cycle reminder rows and update the source-backed dynamic audit-call inventory.
- [x] Run focused PostgreSQL worker and monitoring tests.

### Task 4: Record the implementation and run repository gates

**Files:**
- Modify: `docs/implementation/CONTRIBUTION_GROW_AUDIT_PROGRESS.md`
- Modify: `docs/implementation/uvse-production-readiness-audit.md`
- Modify: `docs/implementation/uvse-readiness-traceability.md` only where the F-08 status or blocker table requires it.

- [x] Record the schema, lifecycle, dispatch, monitoring, and exact test evidence; keep scheduler host activation unclaimed.
- [x] Refresh the code-review graph after source changes and review changed flows/tests against source.
- [x] Run required API checks: `uv lock --check`, Ruff lint/format, mypy, Pyright, architecture, full warning-strict pytest against the guarded disposable PostgreSQL database, and `git diff --check`.
- [ ] Commit the focused API change on `main`; push only after all required checks pass.
