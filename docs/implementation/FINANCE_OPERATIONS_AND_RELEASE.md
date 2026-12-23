# Finance Operations and Release Runbook

**State:** operational draft for sandbox/test use; production is **NO-GO**.
**Owners:** Finance operations, API on-call, organization administrator.
**Scope:** UVSE FastAPI Finance, audit, inbox/email delivery, Daraja sandbox and contribution obligations.

This runbook describes safe response using current UVSE-owned APIs and data. Never repair balances by editing projections or journal rows, replay a provider request by resending it, or inspect a customer's full phone/identity value in logs. Use the immutable audit, request, provider-event, journal, inbox and delivery records as evidence. Escalate uncertain money states; preserve holds until reconciliation resolves them.

### Former-member late-credit payout review in the local sandbox

The restricted receipt owner can quote and submit a case for a verified transfer compensation, duplicate-withdrawal correction or independently approved provider reversal from the original wallet. The request uses the previously verified, unrevoked wallet destination, Wallet PIN and recent sign-in TOTP. The configured withdrawal policy splits that single credit into a whole-KES principal and the disclosed fee only when the sum is exact.

The selected Branch Admin for the original exit Branch reviews the same terms digest with recent TOTP and verified independence. If the fee policy changes or the destination is revoked before approval, the member can confirm revised terms with fresh TOTP and PIN. A new case supersedes the stale case while retaining its request and review history. An approved case enters `approved_awaiting_settlement`. The workflow requires verified exit completion and person-link evidence before a governed payment can proceed.

The separate local sandbox terminal-failure correction accepts a verified status bound to the original payout and exact terms. Independent Platform Admins with current verified person bindings and distinct original parties must propose and approve the release. Approval releases the original reservation and keeps the posted balance and original review. The private case status becomes `failed_hold_released`.

If the proposal's grant is revoked or its verified person binding changes, the case stays pending with its hold intact. This candidate has no replacement, retry or reopening action. The correction uses an internal sandbox boundary and requires a separate compatibility candidate before any operational rollout.

### Collective goal installments in the local sandbox

The selected Group Leader or CBO Admin who approved an installment can settle it with a fresh authenticator proof, the exact installment terms digest and the current funded cycle. The settlement checks the approved three-office business plan, the independent financial approval and the selected member beneficiary's current wallet. The receipt identifies one balanced journal. The scoped installment list shows the settled amount across the goal, and reconciliation reports the remaining cycle balance separately from gross collections.

If a payer refund was requested first, keep the installment unposted and use the existing refund workflow. After an installment posts, use the case-specific residual refund workflow. The ordinary full payer refund command returns `finance_collective_goal_residual_settlement_required` in this state.

### Collective goal residual refunds in the local sandbox

An approved end request for a Group or CBO goal with a posted installment closes the goal to new activity. The undistributed balance stays in its dedicated account in `refund_pending`. Outstanding installments, pending funding and any prior refund activity block this closeout until the existing obligations are resolved.

The program row exposes `residual_closeout_id` for the scoped workflow. The Client and Admin routes use `/api/v1/{audience}/grow/collective-goals/{goal_id}/residual-refunds/{closeout_id}`. A current executive proposes the exact allocation. The three offices approve the same digest through the Client vote route. An eligible active member of the same organization may fill a conflicted office. An independent Group Leader or CBO Admin in the exact owning scope approves and posts through the Admin settlement route. Review and mutation require recent authenticator proof, and mutations require an idempotency key.

Refunds are weighted by verified amounts originally posted from each paying wallet. Whole cents are assigned by largest remainder, with original wallet UUID as the tie-breaker. Posting verifies the current custody, every original wallet and the live quorum, then commits all journals, audit records, inbox notices and the settlement together. The original installments and payment history remain intact. A failed check leaves the residual held for retry. Payers see only their own credit and private in-app notice. The workflow remains limited to the local sandbox.

An original payer with a positive residual share has an unresolved collective obligation from approved cancellation until settlement, even before a refund proposal exists. The obligation blocks a CBO or Branch transfer, blocks a transfer out of the Group that owns the goal, and appears on the voluntary-exit checklist. The existing review paths resume after settlement. A credit received after settlement is still subject to the ordinary wallet balance checks for exit.

### Private evidence for sandbox capital cases

Upload funding support for an existing redemption quote or accounts, resolution and withholding documents for a specific dividend declaration ID. The exact issuer custodian uses the existing approved maker role. The catalogue contains opaque references, checksums, type, size and PDF page count. Validated PDF files are limited to ten pages, and PDFs, JPEGs and PNGs share a 4 MiB limit. Files stay encrypted under their original issuer, Branch, Foundation, case and purpose.

Use the selected original-custody assignment and recent authenticator proof to open each document. Each independent redemption funding approver must open its supporting document in the approval session. The Foundation dividend funding approver must open all three documents. Posting verifies the original bindings and recorded deliveries. Unproved open cases remain held after upgrade. Previously posted receipts retain their existing read and replay paths.

## Identity and wallet identifiers

The 20 November production-goal update makes wallet account numbers and scoped recipient resolution prerequisites to completing onboarding and Send workflows. Each wallet account number must be server-generated, globally unique, immutable and backfilled without changing wallet IDs, balances, holds, or journal history. Completed profiles receive one server-generated globally unique username formed by transliterating first and last names, removing separators, and keeping only lowercase ASCII letters and digits; collision suffixes contain 2–5 random lowercase alphanumeric characters. The username remains stable after a name edit. See the [UVSE identifier and recipient lookup acceptance](https://github.com/unduguvero/uvse/blob/main/docs/readiness/identity-wallet-identifiers-recipient-lookup-2026-11-20.md).

The lookup accepts exact email, username, or wallet account number in a no-store request body. It returns only active destination wallets allowed by the current source wallet, audience, role and organization scope. Client lookup uses the existing same-CBO rules; Admin lookup requires the current Branch Admin capability and Branch subtree. The quote and submission must revalidate the selected wallet and scope. The search result is not authorization.

Run new migration/backfill and concurrency verification only on a named, guarded disposable PostgreSQL database. Keep the reusable seeded E2E database intact. Never include email, account number, PIN, authenticator codes, or raw KYC data in logs or captured evidence. A migration must fail safely when an active identity has no profile from which a username can be generated; do not invent names or recycle identifiers.

### Implementation evidence — 20 November 2026

Migration `0046_identity_wallet_identifiers` and the FastAPI identity/profile/wallet/finance contracts are implemented on the current feature branch. The migration backfills complete existing profiles and wallets, fails closed for an active identity missing a profile, and enforces identifier format, uniqueness and immutability. New profile completion assigns a stable username; new wallets receive a cryptographically random account number. The recipient lookup is `POST /api/v1/finance/recipients/lookup?audience=client|admin`; it accepts the identifier in the request body and returns only eligible wallets. Quotes and requests carry the selected wallet ID and recheck current scope.

The full warning-strict PostgreSQL-backed API suite passed **893 tests with zero skipped** against a named disposable local PostgreSQL instance. On a separate database in that disposable PostgreSQL container, `alembic upgrade head` and `alembic check` passed (`No new upgrade operations detected`). `uv lock --check`, `uv run ruff check .`, `uv run ruff format --check .`, `uv run mypy src/`, `uv run pyright`, `uv run python scripts/check_architecture.py`, and `git diff --check` passed. The reusable seeded E2E database was not used or migrated.

Limited physical-device UI smoke also passed on Samsung SM-A165F: the Client debug build opened the light welcome and login screens; the Admin debug build opened dark login, invitation onboarding step 1, and the expanded pinned “Need help?” footer. Installed debug APK SHA-256 values were Client `cd240869285611ea45071bf3491f2ccab92f01e3e5cf5dbfbdb633742ac4772b` and Admin `fdb83629ad4658496c31dd0e3f1a48ba91cdda07564f888d4e412eacddccad42`. The captured Admin screenshot is a local ignored artifact under `_local/evidence/screenshots/mobile/2026-11-20-wallet-identifiers-qa/`. This smoke does not establish API-backed authentication, completed onboarding, recipient lookup from the device, or a transfer. No real money or provider action was submitted. The remaining onboarding/legal/avatar milestones, broader role/device acceptance, provider settlement and production readiness are still open.

### Client internal-transfer acceptance — 22 November 2026

The Client Android emulator completed seeded password/TOTP sign-in, selected the member workspace, quoted a KES 1.00 internal transfer from the personal wallet to the Ithaca Group wallet, and submitted it with the seeded Wallet PIN and recent authenticator code. The quote showed a KES 0.00 fee; the app reported the transfer posted. Read-only verification against the documented reusable `uvse_e2e` database at `127.0.0.1:5546` found one posted internal-transfer request, a posted two-entry journal, zero held funds on both wallets, a successful `finance.transfer.posted` audit event, and one transactional outbox event. Source and destination posted balances reflected the KES 1.00 debit and credit. No provider endpoint, M-Pesa prompt, or real-money rail was involved.

A preliminary emulator run used the separate `uvse-e2e-qa-copy-20261122` database on port `55436`; that run is not counted as reusable-fixture evidence. The documented reusable fixture was not reset or reseeded, and its pre-existing ambiguous withdrawal record was left untouched. Only the Android emulator was connected during this pass; physical Samsung acceptance remains **NOT_RUN**. The transfer journey does not establish provider settlement or production readiness.

The Admin Android app also completed seeded password/TOTP sign-in and opened the Finance and People routes for Platform Admin, Foundation Admin, Branch Admin, CBO Admin, and Group Leader against the same local API fixture. Only scoped GETs were exercised; each role session was signed out, and no Admin mutation was submitted. This is emulator route acceptance only, not Samsung acceptance or a substitute for the automated authorization and tenant-isolation suite.

### Client physical-device transfer and keyboard acceptance — 23 November 2026

On Samsung SM-A165F, the current Client build kept the transfer-stepper Back and Review controls visible while the Android numeric keyboard was open; Android Back dismissed the keyboard without closing the stepper. The user-authorized app flow then posted one synthetic KES 1.00 internal transfer in the reusable local `uvse_e2e` database. The API returned HTTP 201, the app reported success, and a read-only database query verified a posted request with zero fee and a balanced two-entry journal for 100 minor units. No M-Pesa or other provider endpoint was called, and recipient account details and wallet balances were excluded from evidence. The reusable fixture was not reset or reseeded; it now contains this one additional synthetic transfer. This is one local ledger journey, not provider, Admin, full-device or production acceptance.

### Finance sheet follow-up — 24 November 2026

A further user-authorized Client internal transfer was submitted on Samsung
SM-A165F against the reusable local E2E API. The app showed success and a
read-only query confirmed one additional posted request. No provider endpoint
was called; the fixture was neither reset nor reseeded.

The physical submission preceded the post-success sheet fix and the sheet
remained open until manually dismissed. The UI now closes the sheet after a
posted API response while leaving the success notice on the Finance screen. A
regression test covers that posted response and verifies the closed state.
After the fix, device inspection confirmed the transfer sheet's Back and
Continue actions were fully visible above the Android system navigation area;
the sheet was closed without another submission. Physical post-fix submission,
deposit/withdrawal provider journeys, Admin financial mutations and MGR payout
device acceptance remain unverified. No wallet balances or recipient account
details are included in evidence.

## Feature and release matrix

| Capability | Implemented | Automated tests | Sandbox/device verified | Production enabled | Release state |
| --- | --- | --- | --- | --- | --- |
| Audit, persisted inbox, email outbox | Yes | API and mobile suites | Existing provider/webhook tests; live delivery not part of this pass | No | Internal test use |
| KES ledger, internal transfers, holds, reconciliation | Yes | PostgreSQL-backed suite | Client emulator and one Samsung Client internal transfer posted and ledger-checked against reusable `uvse_e2e`; provider settlement NOT_RUN | No production ledger | No-go |
| STK deposit | Yes | Callback, idempotency and ledger tests | No physical payment prompt or settlement evidence in this pass | No | Sandbox verification pending |
| Withdrawal and B2C status/reconciliation | Yes | Provider, approval, callback and reconciliation tests | No B2C payout submitted | No | Sandbox verification pending; treasury gate |
| Contribution obligations/partial funding | Implemented for enrolled obligations and legacy aggregate records | PostgreSQL enrollment, assignment, ledger and reminder-worker tests | Automated screens only in this pass | No | Scheduler and release checks pending |
| Merry-go-round | Yes: scoped Group rotation, escrow contribution, round payout/refund, recurrence, restart/stop, and explicit recipient-wallet hold-for-review state | Guarded PostgreSQL journeys cover invitation/acceptance, roster approval, partial funding, reconciliation, payout/refund, recipient-wallet hold and manual retry; Client/Admin mobile Grow tests cover the status screens | No current physical-device MGR transaction journey | No production enablement | NO-GO until full finance/legal/operations acceptance; current workflow does not imply fees or penalties |
| Savings, fixed deposits, loans and investments | No | None | No | No | Blocked on product, risk and regulatory review |

“Implemented” means code and contracts exist; it does not mean a provider settlement, customer delivery or production approval has occurred.

### MGR recipient wallet unavailable

If a fully collected round reaches its two release approvals while the selected recipient wallet is missing or inactive, the payout enters `held_for_review`. Keep the collected funds in group escrow; the payout has no journal batch and the cycle and round remain `release_pending`. The two identities recorded as the Branch and owning Group approvals are the only reviewers who can retry from their scoped release queues. They must review and resolve the destination-wallet issue first, then submit a new idempotent approval request. The application does not retry automatically, choose another recipient, refund participants, or expire the payout. Preserve the round's assignments, participant obligations, approval history and hold audit event. If the wallet cannot be restored through an authorized account workflow, leave the funds held and escalate through Finance operations; never edit wallet, escrow or journal rows directly.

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
