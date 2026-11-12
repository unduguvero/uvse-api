# Finance, Audit and Notifications Phase 0–1 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Record UVSE-specific decisions and deliver a reusable, auditable notification foundation that supports PostgreSQL inbox delivery and Resend without enabling live email.

**Architecture:** Extend the existing audit, transactional outbox, encrypted email queue and recipient-owned inbox. Do not create a parallel audit log, mail queue, legacy backend path or a mock finance API. Phase 0 records source-backed decisions and the implementation trace; Phase 1 adds safe event inbox notifications, a Resend transport behind the existing provider boundary, delivery status webhooks and mobile inbox contracts.

**Tech Stack:** Python 3.13, FastAPI, Pydantic v2, SQLAlchemy 2.x, PostgreSQL, Alembic, Uvicorn, Expo/React Native, TypeScript, OpenAPI-generated contracts, pnpm.

**Spec:** `/home/mianni/Projects/undugu-vero/_local/docs/UVSE_Finance_Audit_Notifications_Implementation_Master_Prompt_2026-11-12.md`

## Global Constraints

- `uvse-api` is the only runtime business authority; `undugufcms` is offline reference only.
- KES only; exact minor units; internal transfers are fee-free; withdrawals use the versioned schedule (KES 0–200 free, above 200 at 2% of full payout, half-up to 1 cent).
- Client and Admin audiences remain separate; executive appointments request at their exact organization; only source-scope Group Leader/CBO Admin approvals apply.
- Default one independent approval; no numeric extra-approval threshold is active until explicitly published.
- Resend and M-Pesa live integrations remain off by default; tests use fake/local transports and disposable PostgreSQL.
- All business command, audit and outbox writes share the caller-owned transaction; inbox delivery is idempotent and recipient/audience scoped.
- Never put credentials, secrets, raw provider payloads, unnecessary personal data or full KYC data in audit, outbox or email content.
- Do not merge to `main`, deploy, enable production rails or send real customer email.

## Review Focus

- Multiple recipients for one audit event must produce separate, deduplicated inbox rows without relaxing recipient ownership.
- Replayed or altered Resend webhook identifiers must not rewrite delivery state.
- Provider acceptance must not be represented as confirmed mailbox delivery.
- A stale account/workspace response must not leak a notification into another audience or scope.
- Identity linking must use strong mutual verification and must not merge Client/Admin authorization personas.

---

### Task 1: Phase 0 decision and evidence register

**Files:**
- Create: `docs/architecture/finance-audit-notifications-adr.md`
- Create: `docs/architecture/finance-implementation-traceability.md`
- Create: `docs/implementation/finance-audit-notifications-progress.md`

- [ ] Record authoritative product rules, API/mobile/legacy evidence, current ownership, test baseline, unavailable PostgreSQL environment and unknown product/provider gates.
- [ ] Verify no Django import/provider/table dependency is introduced and that planned work uses the existing audit/outbox/email/inbox owners.
- [ ] Review the matrix against the full master prompt and current confirmed user decisions.

### Task 2: General recipient-owned event inbox

**Files:**
- Modify: `src/uvse_api/domains/notifications/inbox/models.py`
- Modify: `src/uvse_api/domains/notifications/inbox/service.py`
- Modify: `src/uvse_api/domains/notifications/delivery/service.py`
- Modify: `src/uvse_api/api/journeys/notifications.py`
- Create: `alembic/versions/0021_event_notifications.py`
- Test: `tests/test_event_notifications.py`
- Test: `tests/test_foundation_migrations.py`

- [ ] Add failing tests for safe event notification rendering, duplicate fanout, wrong-recipient/audience denial, read persistence and rollback atomicity.
- [ ] Add a separate idempotency key per recipient/audience/event while allowing multiple notifications to reference the same immutable audit event.
- [ ] Keep security notice messages stable; add typed category, title/body, safe resource reference, optional organization scope, severity and archive timestamp.
- [ ] Add bounded unread-count/archive routes only if the final mobile use needs them and preserve existing paths.
- [ ] Register migration constraints and ownership; preserve existing notification rows and safe downgrade behavior.

### Task 3: Resend transport and delivery history

**Files:**
- Modify: `src/uvse_api/integrations/email/providers.py`
- Modify: `src/uvse_api/domains/notifications/delivery/models.py`
- Modify: `src/uvse_api/domains/notifications/delivery/dispatch.py`
- Modify: `src/uvse_api/domains/notifications/delivery/worker.py`
- Modify: `src/uvse_api/core/config.py`
- Test: `tests/test_resend_provider.py`
- Test: `tests/test_security_notices.py`

- [ ] Test provider request payload, stable idempotency key, safe API failure classification, malformed receipt rejection and explicit disabled-by-default configuration.
- [ ] Implement bounded Resend HTTP transport with verified sender, `RESEND_API_KEY`, timeout and stable delivery UUID idempotency.
- [ ] Keep existing local and SMTP paths working. Never log message content, credentials, provider response bodies or arbitrary transport exceptions.
- [ ] Distinguish queued, provider accepted, delivered, bounced, suppressed, failed and dead-letter states without equating acceptance with delivery.

### Task 4: Verified Resend delivery webhooks

**Files:**
- Create: `src/uvse_api/domains/notifications/delivery/webhooks.py`
- Modify: `src/uvse_api/api/router.py`
- Modify: `src/uvse_api/core/config.py`
- Create: `alembic/versions/0022_resend_delivery_events.py`
- Test: `tests/test_resend_webhooks.py`

- [ ] Test raw-body signature verification, timestamp rejection, unknown delivery, duplicate event, changed-payload replay, supported event mapping and transaction rollback.
- [ ] Verify signed raw webhook bytes before parsing; store only a digest and bounded safe event metadata; deduplicate by provider event ID.
- [ ] Apply monotonic delivery status transitions and append audit evidence in the same transaction.
- [ ] Keep endpoint safe when webhook configuration is absent; do not infer delivery from a send response.

### Task 5: Mobile notification contract and surfaces

**Files:**
- Modify: `uvse-mobile/packages/contracts/openapi.json` (authoritative generated snapshot only)
- Regenerate: `uvse-mobile/packages/contracts/src/generated/openapi.ts`
- Modify: `uvse-mobile/packages/api/src/onboarding.ts` or create `packages/api/src/notifications.ts`
- Modify: `uvse-mobile/packages/mobile-runtime/src/services.ts`
- Modify: `uvse-mobile/packages/mobile-runtime/src/session.tsx`
- Modify: `uvse-mobile/packages/mobile-runtime/src/business-screens.tsx`
- Test: API package notification tests and Client/Admin mobile inbox tests

- [ ] Generate types only from the live FastAPI OpenAPI document and run `pnpm contracts:check`.
- [ ] Implement scoped inbox unread/read/archive calls through the protected client.
- [ ] Render title/body/category, safe authorized deep links, unread count and stable pending/error/empty/loading states.
- [ ] Prove both app audiences preserve notification isolation and that workspace/session transitions invalidate stale responses.

### Task 6: Phase verification and review

- [ ] Run API required checks and full suite; provide disposable PostgreSQL and report integration results without skips.
- [ ] Run mobile lint, typecheck, tests and build; run native verification when an Android target is available.
- [ ] Update graph after changes, inspect risk-scored diff and affected flows, review source/tests and run `git diff --check`.
- [ ] Update the progress register with complete, active and blocked work. Commit only a verified phase on the feature branch; do not merge or activate production services.
