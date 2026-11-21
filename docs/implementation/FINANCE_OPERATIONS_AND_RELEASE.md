# Finance Operations and Release Runbook

**State:** operational draft for sandbox/test use; production is **NO-GO**.
**Owners:** Finance operations, API on-call, organization administrator.
**Scope:** UVSE FastAPI Finance, audit, inbox/email delivery, Daraja sandbox and contribution obligations.

This runbook describes safe response using current UVSE-owned APIs and data. Never repair balances by editing projections or journal rows, replay a provider request by resending it, or inspect a customer's full phone/identity value in logs. Use the immutable audit, request, provider-event, journal, inbox and delivery records as evidence. Escalate uncertain money states; preserve holds until reconciliation resolves them.

## Identity and wallet identifiers

The 20 November production-goal update makes wallet account numbers and scoped recipient resolution prerequisites to completing onboarding and Send workflows. Each wallet account number must be server-generated, globally unique, immutable and backfilled without changing wallet IDs, balances, holds, or journal history. Completed profiles receive one server-generated globally unique username formed by transliterating first and last names, removing separators, and keeping only lowercase ASCII letters and digits; collision suffixes contain 2–5 random lowercase alphanumeric characters. The username remains stable after a name edit. See the [UVSE identifier and recipient lookup acceptance](https://github.com/miannilisso/uvse/blob/main/docs/readiness/identity-wallet-identifiers-recipient-lookup-2026-11-20.md).

The lookup accepts exact email, username, or wallet account number in a no-store request body. It returns only active destination wallets allowed by the current source wallet, audience, role and organization scope. Client lookup uses the existing same-CBO rules; Admin lookup requires the current Branch Admin capability and Branch subtree. The quote and submission must revalidate the selected wallet and scope. The search result is not authorization.

Run new migration/backfill and concurrency verification only on a named, guarded disposable PostgreSQL database. Keep the reusable seeded E2E database intact. Never include email, account number, PIN, authenticator codes, or raw KYC data in logs or captured evidence. A migration must fail safely when an active identity has no profile from which a username can be generated; do not invent names or recycle identifiers.

### Implementation evidence — 20 November 2026

Migration `0046_identity_wallet_identifiers` and the FastAPI identity/profile/wallet/finance contracts are implemented on the current feature branch. The migration backfills complete existing profiles and wallets, fails closed for an active identity missing a profile, and enforces identifier format, uniqueness and immutability. New profile completion assigns a stable username; new wallets receive a cryptographically random account number. The recipient lookup is `POST /api/v1/finance/recipients/lookup?audience=client|admin`; it accepts the identifier in the request body and returns only eligible wallets. Quotes and requests carry the selected wallet ID and recheck current scope.

The full warning-strict PostgreSQL-backed API suite passed **893 tests with zero skipped** against a named disposable local PostgreSQL instance. On a separate database in that disposable PostgreSQL container, `alembic upgrade head` and `alembic check` passed (`No new upgrade operations detected`). `uv lock --check`, `uv run ruff check .`, `uv run ruff format --check .`, `uv run mypy src/`, `uv run pyright`, `uv run python scripts/check_architecture.py`, and `git diff --check` passed. The reusable seeded E2E database was not used or migrated.

Limited physical-device UI smoke also passed on Samsung SM-A165F: the Client debug build opened the light welcome and login screens; the Admin debug build opened dark login, invitation onboarding step 1, and the expanded pinned “Need help?” footer. Installed debug APK SHA-256 values were Client `cd240869285611ea45071bf3491f2ccab92f01e3e5cf5dbfbdb633742ac4772b` and Admin `fdb83629ad4658496c31dd0e3f1a48ba91cdda07564f888d4e412eacddccad42`. The captured Admin screenshot is a local ignored artifact under `_local/evidence/screenshots/mobile/2026-11-20-wallet-identifiers-qa/`. This smoke does not establish API-backed authentication, completed onboarding, recipient lookup from the device, or a transfer. No real money or provider action was submitted. The remaining onboarding/legal/avatar milestones, broader role/device acceptance, provider settlement and production readiness are still open.

## Feature and release matrix

| Capability | Implemented | Automated tests | Sandbox/device verified | Production enabled | Release state |
| --- | --- | --- | --- | --- | --- |
| Audit, persisted inbox, email outbox | Yes | API and mobile suites | Existing provider/webhook tests; live delivery not part of this pass | No | Internal test use |
| KES ledger, internal transfers, holds, reconciliation | Yes | PostgreSQL-backed suite | Prior native navigation evidence; current end-to-end transaction evidence is limited | No production ledger | No-go |
| STK deposit | Yes | Callback, idempotency and ledger tests | No physical payment prompt or settlement evidence in this pass | No | Sandbox verification pending |
| Withdrawal and B2C status/reconciliation | Yes | Provider, approval, callback and reconciliation tests | No B2C payout submitted | No | Sandbox verification pending; treasury gate |
| Contribution obligations/partial funding | Implemented for enrolled obligations and legacy aggregate records | PostgreSQL enrollment, assignment, ledger and reminder-worker tests | Automated screens only in this pass | No | Scheduler and release checks pending |
| Merry-go-round | Yes: scoped Group rotation, escrow contribution, round payout/refund, recurrence and restart/stop APIs | Guarded PostgreSQL journeys cover invitation/acceptance, roster approval, partial funding, reconciliation, payout/refund and next-cycle behavior; Client/Admin mobile Grow tests cover the status screens | No current physical-device MGR transaction journey | No production enablement | NO-GO until full finance/legal/operations acceptance; current workflow does not imply fees or penalties |
| Savings, fixed deposits, loans and investments | No | None | No | No | Blocked on product, risk and regulatory review |

“Implemented” means code and contracts exist; it does not mean a provider settlement, customer delivery or production approval has occurred.

## Money state and incident handling

### Unknown or delayed provider result

1. Keep the intent and source hold in its current state. Do not create a second request or manually release funds.
2. Locate the Finance request by its public reference, then inspect linked provider dispatch, callback/status-query events, immutable audit event, hold and journal entries using authorized Admin reconciliation surfaces.
3. Request a Daraja TransactionStatus query only through the assigned CBO/Group scoped endpoint and fresh TOTP. Never query another organization's source.
4. Compare provider correlation and amount/currency/receipt against the request. A pending, missing, contradictory or mismatched result remains unresolved and must retain/freeze funds as the API dictates.
5. If provider outcome and ledger disagree, open a reconciliation incident with request ID, provider correlation ID, masked destination, expected amount, observed status and audit IDs. Do not put credentials, callback capability URLs, raw MSISDN, raw callback bodies or PIN/TOTP material in the ticket.
6. Release or settle only through the authorized idempotent state transition after authoritative evidence. Record operator, evidence reference, decision and follow-up audit event.

### Callback replay or mismatch

- Callback responses acknowledge only the protocol receipt; HTTP success is not settlement evidence.
- Verify callback authenticity/capability, freshness, intent correlation, amount and currency using persisted event metadata and audit evidence.
- Duplicate matching events must be idempotent. A late or contradictory event is retained as evidence and routed to reconciliation; never create a second journal posting.
- Ensure API access logs redact the high-entropy callback capability path. Preserve digest-only callback bodies as designed; do not enable raw-body logging for diagnosis.

### Ledger, hold or balance mismatch

- Stop new money movement for the affected account/scope through the approved operational feature control. Do not patch wallet projection, hold or journal data directly.
- Run the read-only Finance reconciliation operation against the exact owner/purpose and capture the discrepancy, related journal IDs and hold/request IDs.
- Check for duplicate source event, incomplete transaction rollback, stale provider result or missing settlement reconciliation. The journal is accounting truth; projection repair requires a separately reviewed audited repair procedure (not currently exposed).
- Escalate any negative available balance, unbalanced journal, unexplained hold or missing audit/outbox record as a severity-one money integrity incident.

## Audit, inbox and email operations

- Business mutation, audit and in-app notice/outbox intent are expected to commit in the caller's transaction. A failed provider email attempt must not reverse a committed financial event.
- Check outbox status, attempt count, lease expiry, suppression reason and dead-letter state; distinguish `provider_accepted` from confirmed delivery. Do not claim inbox delivery based only on Resend acceptance.
- Retry only via the existing idempotent worker/replay mechanism. Before any replay, verify the original event/delivery identity and recipient; never create a new financial command to make a notice retry.
- Resend is opt-in and must remain disabled until sender/domain, webhook secret, suppression behavior, privacy review and recipient-safe templates are approved. Provider event webhook verification uses the raw request signature but stores no raw body.
- Audit records are append-only. Use authorized scoped reads. If a required audit event is absent, do not infer the underlying action succeeded; investigate the transaction and raise an incident.

## Contributions and deadline reminders

- Admin creates an obligation with a deadline. For mobile entry, the selected Nairobi calendar date is converted to `23:59:59 Africa/Nairobi` and submitted as an offset-aware timestamp.
- An Admin invitation must be accepted by the member before Admin approval and assigned amount. A member may also request to join; an Admin must approve and assign the amount. Pending, declined and unassigned subscribers cannot pay or receive reminders.
- Client funding is limited to the member's assigned remainder and the obligation's total remainder. Multiple partial wallet payments are allowed. Contribution transfers use one organization wallet destination; split transfers cannot be recorded as one contribution payment.
- Deadline rows are durable and created at obligation creation for 72-hour, 24-hour, 6-hour and 1-hour stages. The worker rechecks open/unfunded obligation, active membership and unpaid assignment before queueing in-app and email notices. Email is queued transactionally; Resend delivery is asynchronous.
- An obligation or member that is fully paid receives no later reminder. Legacy obligations with no subscription rows preserve their aggregate payment behavior and do not produce individual reminders.
- The worker must be scheduled every minute. Example cron entry (run as the API service user, from the API repository, with the production database and proof-encryption/integrity keys loaded into the environment):

  ```cron
  * * * * * cd /srv/uvse/uvse-api && uv run uvse-dispatch-contribution-reminders --limit 50 >> /var/log/uvse/contribution-reminders.log 2>&1
  ```

  Local one-batch invocation: `uv run uvse-dispatch-contribution-reminders --limit 50`. A successful invocation prints `processed=<count>`; it does not call Resend inline. Until a recurring scheduler is configured and monitored, reminders are implemented but not operationally active.

## Disposable test database and migration verification

Use only the workspace's guarded disposable PostgreSQL target for persistence tests. Check the target host/port/database before running migrations or cleanup. Never use production, historical Django databases or the reusable E2E dataset for destructive migration tests.

```sh
UVSE_TEST_DATABASE_URL='postgresql+psycopg://postgres@localhost:55432/uvse_foundation_test' uv run pytest -q
```

Run migration upgrade, downgrade and re-upgrade only against a newly created disposable database and confirm no unrelated containers or volumes will be removed. After migrations, run `alembic check` to detect metadata drift. Save test output and migration revision IDs with the release evidence.

## Go/no-go checklist

Before any real-money flow or customer email is enabled, require all of the following:

- Written authorization for the exact production capability, account, amount limits, provider and audience.
- Provider production onboarding, callback endpoint, credentials, settlement/funding/clearing model, reconciliation owner and tested exception path.
- Approved Kenyan legal/regulatory and customer-protection analysis for the exact financial product and custody/credit model.
- Independent review of authorization, tenant scope, MFA, PIN, idempotency, concurrency, audit immutability, webhook replay and reconciliation controls.
- Green required API and mobile checks, disposable PostgreSQL migration rehearsal, failure-injection tests and cross-repo Client/Admin acceptance evidence.
- Tested runbook, on-call owner, alert thresholds, provider outage procedure, notification delivery procedure and incident escalation path.
- A reviewed release matrix explicitly distinguishes implemented, automated-tested, sandbox-verified and production-enabled states.

Current decision: production money rails and customer email remain off. STK and B2C are pending sandbox transaction/device evidence; B2C additionally lacks an approved funded treasury/clearing model. The scoped Group MGR workflow is implemented and API-backed, but production enablement remains NO-GO pending the listed finance, legal, operational and device acceptance gates. Savings, loans and investments remain unavailable pending product, risk and regulatory review.
