# UVSE Production Readiness — Inputs Needed

**Prepared:** 16 November 2026; current decision update recorded 17 November 2026.
**Purpose:** Capture the owner decisions, operational facts and approvals needed to close the production-readiness gates in [the audit](uvse-production-readiness-audit.md).

This is not a request to send secrets. Do **not** paste passwords, API keys, TOTP seeds, recovery codes, KYC files, private account data, full phone numbers or callback capability URLs into this document or chat. Configure secrets directly in the approved secret manager and provide only non-secret status/ownership information here.

## What is already decided

The following decisions are already present in the project context and do not need to be re-decided:

- FastAPI owns all new UVSE persistence, API contracts, audit, finance and notifications; `undugufcms` is reference-only.
- Client Member and Admin staff accounts use different app audiences. A staff identity does not get Member role; use a separate invited account for member business services.
- Executives are member appointments (Chairperson, Secretary, Treasurer), equal offices, with separate organization-scoped appointment history. They use Client and may initiate approved proposals; Admin/Group Leader/CBO Admin authority remains separate.
- Internal transfers are KES, fee-free and ledger-only; Daraja is for deposit/withdrawal. Withdrawal fee rule is configurable; request policy is documented in current finance design. A member requests reversal of their own withdrawal and receives the full original debit only after confirmed provider success.
- Contribution payments are partial per assigned amount, in-app/email reminders target only active approved subscribers with unpaid balances, and reminder work must be durable/idempotent. Members accept an invitation before Admin approval/amount assignment.
- Goal/MGR escrow release or refund needs distinct Branch custodian and owning-organization Admin approvals. Early-end refunds return to each payer’s source wallet. MGR full-round and recipient-order rules are documented in the approved design.
- Lost-factor recovery uses manual review of verified photo ID. Client Community Updates stay disabled without a real Client API contract. Native device evidence should be captured on the already-used Samsung A16 when available.
- Web is future Client/Admin audience parity; mobile is current priority.

## Inputs and why they matter

| Priority | Input / decision | Why needed | What to provide (no secrets) |
| --- | --- | --- | --- |
| P0 | **Production deployment owner and target** | The API, database and workers have no demonstrated production home. Worker docs assume systemd paths and a dedicated service user that may not match the actual host. | Hosting provider/environment, region, API/worker ownership, service account name, deployment path convention, network/security contact and intended launch window. Say “undecided” if none. |
| P0 | **Production database/recovery policy** | Financial integrity and immutable audit depend on independent production storage, safe migration identity and tested recovery. | Managed PostgreSQL option, backup/PITR owner, retention, recovery point/time objectives, restore rehearsal owner, migration/runtime role separation and incident contact. Do not send connection strings. |
| P0 | **Secret-management location** | Daraja, Resend, proof-encryption and signing keys must not be copied from local development files or committed to Git. | Name the approved secret manager and production secret administrators. Confirm production keys will be provisioned there and rotated under a documented procedure; never send values. |
| P0 | **Public HTTPS provider callback ingress** | Daraja callbacks cannot settle a payment unless the callback endpoint is reachable, authenticated, correlated and redacted at the edge. | Domain/tunnel/Cloudflare or hosting ingress choice; TLS and ingress owner; sandbox callback URL registration owner; webhook path logging/redaction policy. Share only the public base URL if safe—not one-shot capability paths or tokens. |
| P0 | **Daraja sandbox test session** | STK, B2C, transaction-status and reversal flows have not been verified end to end. | Confirm sandbox app/product setup is still active, which already-configured test number to use for STK and payout party, who can approve the sandbox prompt, and a time when the prompt can be observed. Do not provide PINs. State whether the current local sandbox credentials are still valid without quoting them. |
| P0 | **Resend sender and operations owner** | In-app inbox and email queue exist, but live email delivery, suppression and alerts are not demonstrated. | Verified sending domain/from-name, DNS/domain owner, webhook configuration owner, bounce/complaint suppression owner, test recipient addresses (synthetic or approved), and who receives delivery/dead-letter alerts. Do not include the Resend API key. |
| P0 | **Contribution/email scheduler monitoring target** | systemd units are not installed/enabled/monitored. Reminders, recurring-cycle preparation and email outbox dispatch will not happen without a bounded worker. | Host, timer frequency (current proposal: bounded minute run), alert destination, monitoring system, on-call owner, log retention, allowed maintenance window and rollback contact. |
| P0 | **Legal/regulated money-flow review** | Escrow-like pooled contributions, MGR rotation, refunds, customer funds, fees and dormant balances can trigger obligations outside code. | Legal/compliance reviewer and written position on Kenya custody/segregation, permissible product representation, payout/refund timing, dormant balances, fees/tax, disputes, member exit/death and any license/partner requirements. If not yet reviewed, name reviewer/date. |
| P0 | **Launch support coverage** | There is no API Support case workflow. Members need a safe path for wallet disputes, failed withdrawals, account lockout, privacy requests and contribution issues. | Choose (a) external staffed support process for initial launch or (b) FastAPI Support implementation. Name accountable team, safe contact channel, business hours/urgent finance escalation, languages, SLA targets and identity-verification policy. |
| P1 | **First Foundation Admin operator ceremony** | The code creates a pending first admin and locks future bootstrap; it does not define full break-glass or operator identity assurance. | Name the accountable operator role, second-person approver, evidence record location, admin factor reset/compromise response, platform-grant revocation/reactivation and database restore approver. Do not provide the operator password. |
| P1 | **Security and recovery staffing** | Photo-ID manual recovery is implemented as a flow but still needs named reviewers, separation and retention rules. | Which Admin role/team may review; whether two-person review is required; service SLA; appeals; rejection; retention/deletion period; encryption-key custodians; audit-reviewer and account recovery escalation. |
| P1 | **Data privacy/retention** | Profile matching, identity links, KYC and photo-ID evidence require a lawful purpose and controlled lifecycle. | Approved data inventory, retention/deletion schedule, legal basis/consent text owner, breach notification process, privacy request contact, and policy for correcting or unlinking duplicate identities. Confirm that account linking always requires explicit proof/control rather than automatic name/phone matching. |
| P1 | **Exact role/scope policy owner** | Current permissions are narrower than the full role matrix supplied; Group/CBO/Branch operational CRUD and assignment targets need route-level tests. | Confirm the policy owner for Foundation/Branch/CBO/Group decisions, especially who can archive each child, invite/assign staff, approve membership, view private data and approve escrow. Existing user-supplied role rules can be signed into an authoritative table. |
| P1 | **Notification event and preference policy** | The current action catalog tracks source writers but recipient/channel policy remains incomplete. | For critical categories (security, invitation, membership, finance request/decision, provider failure, contribution deadline, payout/refund, KYC/recovery), identify recipient(s), required in-app/email behavior, optional preferences, copy owner, language(s), sensitive fields forbidden, and escalation/quiet-hour policy. |
| P1 | **Finance thresholds and fee publication owner** | Code supports changeable policy, but production needs effective dates and user-visible disclosures. | Name who may propose/approve/publish fee and approval thresholds, how many distinct approvals above each amount, rounding/fee tax treatment, member-facing notice/effective date and emergency rollback policy. Do not change the already-approved KES rules in code without a separately approved policy. |
| P1 | **Grow product policy closure** | Current tracker marks matching/broader cross-organization participation open and welfare absent; savings/loans/investments are future work. | Confirm exact matching examples, when target changes, who can enroll other members or child organizations, welfare privacy, late-deadline/end behavior, recurring-cycle opt-out, MGR start/restart/stop and whether loans/savings/investments are excluded from the first production launch. |
| P2 | **Web launch timing** | `uvse-web` is shell-only and its docs describe an unapproved Django source-of-truth transition. | Confirm mobile-only initial launch vs planned web parity milestone, whether web must ship before launch, and the product owner for secure separate Client/Admin BFF sessions. |
| P2 | **Push notifications** | The workspace has Expo notification dependency/mocks but no confirmed production push token/provider flow; the agreed channels are in-app and email. | Confirm whether push is a later optional channel or a launch requirement. If required, name provider, opt-in policy, token lifecycle owner and sensitive-content policy. |
| P3 | **Future shared UI convergence** | NativeKit is the selected reusable UI library and the mobile source cutover is complete; NativeKit remains prerelease. UVSE SurfaceKit is README-only, and design tokens remain duplicated between mobile and a separate package. | No decision is needed on deferring NativeKit. Assign an owner and timing for any future web/SurfaceKit adoption and token convergence. Keep this separate from mobile financial-safety gates. |

## Fastest response format

Fill in the non-secret fields below, or write `undecided` and name an owner/date. The P0 rows are the minimum needed to schedule a credible production-readiness closure:

```text
Production host/provider and region:
Production service/operations owner:
Database/backups/restore owner:
Secret manager (name only):
Public HTTPS callback ingress owner/base domain:
Daraja sandbox active (yes/no/unknown):
Sandbox STK test-number choice (existing configured number label only):
Who can observe/approve sandbox STK prompt:
Resend domain and sender owner:
Worker monitor and alert destination (team/channel, not a credential):
Legal/compliance reviewer and target date:
Initial launch support method and accountable owner:
First-admin operator/second-person approver roles:
Initial launch target (mobile-only or web too):
Items still undecided and decision owner/date:
```

Once these are known, the audit’s P0 sequence can be converted into deployable runbooks and evidence-backed acceptance tests without reopening decisions already approved in the project history.

## Owner, target, status and evidence ledger

**Updated:** 17 November 2026. Unknown owners and dates are explicit; no names, credentials or approvals are inferred from repository history. Keep the details in [the cross-repo traceability register](uvse-readiness-traceability.md).

| Decision | Owner | Target date | Status | Evidence link |
| --- | --- | --- | --- | --- |
| Production provider/region and API/worker owner | UNASSIGNED | UNSET | BLOCKED_OWNER_INPUT | [Traceability: hosting](uvse-readiness-traceability.md) |
| Database/PITR/recovery and restore owner | UNASSIGNED | UNSET | BLOCKED_OWNER_INPUT | [Traceability: PostgreSQL](uvse-readiness-traceability.md) |
| Approved secret manager/key custodians | UNASSIGNED | UNSET | BLOCKED_OWNER_INPUT | [Traceability: secrets and ingress](uvse-readiness-traceability.md) |
| HTTPS callback ingress and redaction owner | UNASSIGNED | UNSET | BLOCKED_OWNER_INPUT | [Traceability: secrets and ingress](uvse-readiness-traceability.md) |
| Daraja sandbox operator/session | UNASSIGNED | UNSET | BLOCKED_EXTERNAL_OPERATOR | [Traceability: Daraja](uvse-readiness-traceability.md) |
| Resend sender, webhook, suppression and alert owner | UNASSIGNED | UNSET | BLOCKED_OWNER_INPUT | [Traceability: Resend and workers](uvse-readiness-traceability.md) |
| Worker schedule/monitoring and dead-letter owner | UNASSIGNED | UNSET | BLOCKED_OWNER_INPUT | [Traceability: Resend and workers](uvse-readiness-traceability.md) |
| Legal pooled-funds, escrow, fee and privacy reviewer | UNASSIGNED | UNSET | BLOCKED_OWNER_INPUT | [Traceability: legal and privacy](uvse-readiness-traceability.md) |
| Support and incident-response lead | UNASSIGNED | UNSET | BLOCKED_OWNER_INPUT | [Traceability: support](uvse-readiness-traceability.md) |
| First Foundation Admin operator/second approver | UNASSIGNED | UNSET | BLOCKED_OWNER_INPUT | [Traceability: bootstrap](uvse-readiness-traceability.md) |
| Role/scope, notification and Grow policy owners | UNASSIGNED | UNSET | OPEN_POLICY_INPUT | [Traceability: P1 policy](uvse-readiness-traceability.md) |
| Mobile-only/web, iOS/tablet and push scope | UNASSIGNED | UNSET | OPEN_SCOPE_DECISION | [Traceability: web and push](uvse-readiness-traceability.md) |

17 November 2026 update: NativeKit adoption is implemented in current mobile source; there are no old UI-kit/design-token visual imports. Current Client/Admin debug APKs were installed and selected dark-mode routes were exercised on Samsung SM-A165F. Local all-ABI release-variant APKs built but were not installed or production-signing reviewed. The reusable README-documented E2E fixture passed the synthetic auth/scoped-read journeys but is not the disposable pytest database and is not provider or finance evidence. Named owners, legal/operations/security signoffs, provider sandbox evidence and other P0 inputs remain unassigned or open. See the current journey matrix and addendum in [the traceability ledger](uvse-readiness-traceability.md).

17 November 2026 Expo SDK patch follow-up: latest aligned Client/Admin debug APKs reached Welcome only; seeded login and selected dark product routes remain evidenced on the earlier alpha.6 binaries. Release-variant APKs built for all four ABIs but were not installed or production-signing reviewed. Expo packages pass app version checks. One warm-Metro Router mismatch produced a startup RangeError that did not recur after cache clear; the likely stale-cache explanation is not confirmed. No owner input, legal signoff, provider action or financial mutation was added by this verification.
