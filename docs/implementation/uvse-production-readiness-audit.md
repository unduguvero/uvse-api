# UVSE Production Readiness Audit

**Audit date:** 16 November 2026 (Africa/Nairobi)
**Workspace:** `/home/mianni/Projects/undugu-vero`
**Priority:** FastAPI (`uvse-api`) and native Client/Admin (`uvse-mobile`); web, shared UI and legacy repositories included for ownership and future audience parity.
**Decision:** **Not production ready.** The API and mobile apps have a substantial independent implementation and recent reported automated checks, but money movement, operational workers, legal/compliance policy, audit/notification coverage, Support, and several role-specific organization workflows have not passed release gates.

This is a source-backed readiness audit, not a penetration test, regulator opinion, provider certification, or full line-by-line code review. The current system is the code and evidence described below; legacy documents and screenshots are not implementation proof.

## Executive summary

The workspace has moved materially beyond the October onboarding audit. `uvse-api` owns identity, authorization, organizations, ledger, compliance, audit, inbox/outbox, Finance and Grow persistence. `uvse-mobile` has separate Client and Admin audiences, current login/session flows, Community, Finance, and contribution/MGR Grow screens. The generated mobile OpenAPI snapshot contains 163 paths and 169 operations.

The latest recorded API suite is 874 tests with zero skips, and the latest recorded mobile workspace run passed test, lint, typecheck, build and contract checks. These are dated results in the API progress tracker, not checks rerun for this audit. Device evidence verifies onboarding/login/workspace and KYC/placement review on earlier journeys, and current Grow tabs in both themes. It does **not** verify a Daraja deposit or withdrawal, contribution payment through escrow release/refund, MGR settlement, Resend delivery, or worker operation.

The most important blockers are:

1. No production hosting, secrets, database recovery, monitoring, callback ingress or worker activation has been demonstrated. Contribution/email systemd units are repository artifacts only.
2. Daraja sandbox money journeys remain unverified end to end. Earlier local status notes record unresolved callbacks and no settled wallet journal; the newest release tracker still says no provider transaction was sent.
3. The audit action inventory is source-complete only for discovered writer sites: 82 literal actions, 95 literal call sites and 32 dynamic call sites. Recipient/channel policy is explicitly incomplete.
4. Organization authority exists in service/policy code, but the public Community route surface does not provide the full Branch/CBO/Group CRUD and scoped lifecycle work requested. The Organization domain registry still says `planned`.
5. Support/case management has no active FastAPI routes. A cached bytecode remnant references a removed legacy category pilot; it is not tracked source or an active route.
6. Web Client/Admin remain informational shells with only a process-health bridge. Their README/architecture docs incorrectly describe Django as the current system of record, which conflicts with the approved FastAPI-owned boundary.
7. Several current-facing docs are stale or contradict the latest API source and evidence. Operational decisions must not be made from the older status tables.

## Implementation progress addendum

**Updated:** 17 November 2026 (Africa/Nairobi). The audit findings below remain a dated readiness snapshot; this addendum tracks work started from the audit and the mobile design references.

**Implementation branch:** `feat/mobile-welcome-readiness` in `uvse-api` and `uvse-mobile`. The mobile frontend slices are recorded in commits `61819fe` (launcher/welcome), `90c4552` (login/progress), `1ab778e` (Profile/KYC/Summary presentation) and `0317f5c` (explicit Admin staff-invitation entry). They are local commits and have not been pushed.

| Work item | Status | Evidence / next check |
| --- | --- | --- |
| Client launcher branding | Verified on device. `apps/client/app.json` selects the supplied light logo and matching adaptive background. | Expo public config resolved both icon assets. A fresh Android debug build succeeded and installed on Samsung SM_A165F. The App info icon is captured in [`2026-11-17-client-launcher`](../../../_local/evidence/screenshots/mobile/2026-11-17-client-launcher/README.md). |
| Welcome-screen frontend slice | Implemented in the shared mobile UI kit; Client light and Admin dark renderings verified on Samsung SM_A165F. | Captures in [`2026-11-17-client-launcher`](../../../_local/evidence/screenshots/mobile/2026-11-17-client-launcher/README.md) and [`2026-11-17-auth-entry-forms`](../../../_local/evidence/screenshots/mobile/2026-11-17-auth-entry-forms/README.md) show the role-specific welcome UI. Component tests cover copy, destinations and button styles. |
| Returning login and onboarding frontend slice | Login UI is rendered in Client light and Admin dark. Profile fields, KYC actions and Summary data are grouped into themed cards; the accessible progress card marks Profile/KYC/Security/Summary. Admin welcome now calls its staff invitation route “Use a staff invitation,” separating it from Client community signup. Automated login and onboarding journeys pass; no device authentication or active onboarding continuation was available. | See [`2026-11-17-auth-entry-forms`](../../../_local/evidence/screenshots/mobile/2026-11-17-auth-entry-forms/README.md), including the refreshed Admin dark capture. The API ports were free; no credential was submitted and no success state was fabricated. Verify the onboarding bodies on-device with a real pending test account. |
| Broader Client/Admin visual refresh | Open. | Continue with the Profile, KYC, Security and Summary form presentation, then authenticated Home, Finance, Grow, Community, Settings and Notifications. Keep API-backed state authoritative; do not copy demo amounts/actions as product behavior. |
| NativeKit adoption | Gated, not started. | The migration plan and this audit identify Expo/Android compatibility as unverified. Keep the existing mobile UI kit and tokens until a packed consumer/device smoke test passes. |
| API production-readiness closure | Open; the overall decision remains **NO-GO**. | Continue the P0/P1 checklist and record fresh test, device and operational evidence here. |

## Scope, method and evidence limits

### Repositories reviewed

| Repository | Current branch / HEAD at latest clean sync | Role in the workspace | Readiness finding |
| --- | --- | --- | --- |
| `uvse-api` | `main` / `d5ddc2c` | Authoritative FastAPI API, database, migrations and domain rules | Main application surface; latest recorded checks pass, production operations and some policies remain open. The post-audit commit adds documentation only. |
| `uvse-mobile` | `main` / `15dd825` | Expo Client and Admin apps, shared runtime/API contracts | Current native delivery surface; reported checks pass; live financial journeys remain unverified. The post-audit commit adds docs/assets; the launcher config change is tracked in the addendum above. |
| `uvse-web` | `main` / `204114a` | Future web Client/Admin and Sanity Studio | Client/Admin are placeholder pages; no login or business workflow is connected. |
| `undugufcms` | `main` / `f7a7589` | Historical Django reference only | Must not be used as runtime API, auth, table, fallback or migration infrastructure. |
| `uvse-nativekit` | `main` / `afe9a19` | Standalone pre-release component library | Not consumed by `uvse-mobile`; Android/Expo compatibility and visual acceptance are not complete. |
| `uvse-design-tokens` | `main` / `34bc989` | Independent shared brand token foundation | Not the mobile app’s active token package; duplicate token sources can drift. |
| `uvse-surfacekit` | `main` / `b735469` | Planned UVSE web component library | README-only foundation; package/build/components do not exist. |
| `surfacekit` | `main` / `db22aad` | Generic React component library | No evidence of use by UVSE apps. Keep distinct from UVSE product policy. |

At the latest clean sync, `uvse-api` and `uvse-mobile` were on `main` and matched `origin/main`; their post-audit documentation commits are reflected in the repository table. The original audit review itself did not change source, test, configuration, database, provider or credential files and did not run a test suite, migration, app build, provider call or database mutation. Subsequent implementation work is recorded separately in the addendum. `_local` is a workspace evidence/docs area, not a Git repository.

Code Review Graph was used to narrow architecture and dependencies for the eight workspace repositories; source and contracts were then checked directly. The UVSE SurfaceKit graph contains no code nodes because it is only a README repository. Graph findings are architectural hints, not security findings.

The automatic Codex Security Deep Scan did not run: its worker could not obtain the managed read-only filesystem permission profile required by the scanner. No Deep Scan findings exist from this attempt. Manual source inspection continued. Daybreak advisories were not granted, so protected advisory details could not be used. This leaves a security-assurance gap; it does not itself establish a vulnerability.

The local evidence tree contains hundreds of files. I reviewed the key current progress/runbook docs and screenshot manifests/READMEs, not every raw log or image individually. Where this report describes a screenshot, it maps the screen based on its manifest/README. It does not claim that every pixel was independently re-inspected during this audit. No secret values, private KYC files or raw provider payloads were opened.

### Evidence notation

- **Source exists:** current implementation/contracts expose the flow.
- **Automated evidence reported:** latest relevant test result is recorded in a current repo document; it was not rerun here.
- **Device evidence:** local physical-device manifest reports the flow/screen. A screenshot proves the shown state only, not a financial mutation.
- **Operationally active:** deployed, configured, monitored runtime evidence exists. None of the worker/provider delivery paths below meet this bar yet.
- **Release ready:** all applicable product, security, operational, native and legal gates are satisfied. No assessed financial feature meets this bar.

## Journey and workflow inventory

### Identity and access

| Journey | Audience / actor | Current evidence | Remaining acceptance work |
| --- | --- | --- | --- |
| Admin invitation → resolve proof → legal consent → email verification → profile → optional KYC → TOTP/recovery acknowledgement → Wallet PIN → summary → activation/workspace | Admin personas | API routes and mobile onboarding exist. 11 November evidence reports Client/Admin onboarding/login/workspace paths; the current mobile README documents separate Profile/KYC/Security/Summary steps. | Recheck current bundle on device, including failed/expired invitation, legal-version conflict, delayed confirmation recovery, and a new Admin bootstrap through a real operator ceremony. |
| Same onboarding for a Member | Client | Source and 11 November device evidence report completed onboarding and home. | Repeat on current build and retain negative/expiry/retry evidence. Do not infer access from verified email alone. |
| Returning password + TOTP login, scoped workspace selection, refresh rotation/reuse response, current-session sign-out, session list/revoke/logout-all | Client and Admin, separate account classes | API/mobile routes and tests exist. 16 November Samsung evidence verifies Client logout returns to welcome/sign-in. Greek fixture run previously checked login/TOTP/workspace/refresh/inbox/scoped reads for eight accounts. | Native login/TOTP/refresh/revocation and cross-scope switch journeys need current device evidence, including stale-session races, revoked grants and audience crossover denials. |
| Link separate Client/Admin identities | Person proving control of both identities | Current architecture/progress docs report mutual, verified-account linking with fresh TOTP and audit/notice. | Adversarial/concurrency coverage remains; define support/admin conflict resolution and privacy policy. Linking must never merge personas or grant Member access to an Admin account. |
| Lost-factor recovery by manual review of verified photo ID | Client or Admin subject; authorized reviewer | Dedicated API and screens exist; API test exercises proof, reviewer access and subsequent re-enrollment. Recovery does not itself issue a business session. | Establish named reviewer roles, evidence retention/deletion, SLA, escalation and reviewer conflict rules; rehearse secure native capture/review and recovery completion. |
| First Foundation Admin | Trusted operator via CLI, then Admin onboarding | A one-time attributed bootstrap command creates pending records and permanently reserves bootstrap. No public endpoint/default password. | Define two-person operational control, named operator, how an operator is independently authenticated, break-glass recovery, grant revocation/reactivation, disaster recovery and real initial hierarchy ceremony. Current runbook incorrectly says later login/recovery work is absent. |

**Audience boundary:** a Member signs into Client; Admin/Group Leader signs into Admin. An Executive appointment is a Client-member office, not an Admin role. A staff identity needing Member services must use a separately invited Client account. This separation is enforced by fixed route audience/session-purpose checks in `uvse-api/src/uvse_api/api/dependencies/audience.py` and resource permission gates in `uvse-api/src/uvse_api/api/dependencies/authorize.py`.

### Role and scope workflows

| Role / persona | Intended workflows | Implemented surface and remaining gap |
| --- | --- | --- |
| Client Member | Own profile/security/preferences; own CBO and optional Group; group-only privacy-filtered directory; invitations; wallet, transfers, deposits, withdrawals/reversals; Grow participation and payments; own notifications. | Client routes cover Community self-read, invitation response, Finance and Grow. Direct CBO members should see an explicit no-Group state. Verify all directory, invitation and cross-organization negative cases against latest role matrix. Client-audience Community Updates remain unavailable because no real Updates API exists. |
| Executive (Chairperson, Secretary, Treasurer) | Hold a separate appointment at a CBO or Group; initiate eligible organization goals/MGR; participate as a normal Client member. All offices are equal; an Executive cannot approve their own proposal or gain Admin access. | `ExecutiveOffice` has the three offices and appointments are separate from membership/staff assignments. Current Grow proposal gates use verified appointment. Keep all future finance approval behavior out of implicit executive powers; approval policy must remain explicit. |
| Group Leader | Own Group read/update; manage own Group members and invitations; review placement requests; invite eligible Group participants; appoint/demote Group Executives; initiate/approve only authorized group operations. Archive stays with authorized parent admin after blockers. | Community GET/admin, staff revoke, people, appointment/demotion, membership ending, approvals and placement decisions exist. There is no Community route set for full Group directory CRUD/contact/document management; route/UI parity and lifecycle blocker tests remain. |
| CBO Admin | Manage child Groups, members, direct CBO/Group invitations and staff assignments; approve CBO membership; manage executive offices; review own-scope programs and decisions. | Scoped invitations, people/staff read/revoke, membership approvals, Grow and Finance approval paths exist. Full CBO/Group organization CRUD, contact/document settings, complete staff grant/list lifecycle and guarded archive endpoints are not exposed through the 11-operation Community API surface. |
| Branch Admin | Manage assigned Branch descendants; CBO lifecycle/invitations/people; Branch Finance and escrow custody with no approval for Branch-origin transfers; approve/reconcile Branch-held releases as custodian. | Branch transfer and scoped Finance/Grow review support are present in API docs. Branch descendant CRUD/invitation matrix is not exposed as a complete public organization API. Native release/reconciliation is not verified. |
| Foundation Admin | Manage only authorized descendant hierarchy and platform grants according to explicit policy; audit, recovery/KYC and scoped operations; no financial/privacy bypass. | Bootstrap and scoped grants exist. No complete public organization CRUD surface or first-admin/break-glass operational lifecycle is documented. Platform-grant lifecycle requires independent review. |
| Support / operations / audit personnel | Triage cases, disputes, identity issues, callback failures, account recovery and escalations under least privilege and scope. | **Not implemented in FastAPI.** The planned Support category module has no active route. There is an Admin audit read and manual factor-recovery review, but neither is a general Support case lifecycle. No Support Ops role is present in the scoped role enum. |

The current role source is `uvse-api/src/uvse_api/domains/organizations/contracts.py`. It defines Foundation, Branch, CBO and Group scoped Admin roles plus the three Executive offices. Its permission map is narrower than the complete organization-management requirements supplied in the conversation; use the source matrix for implemented authority and the user-approved role matrix for target behavior.

### Mobile screen inventory and screenshot mapping

Current Expo route files exist for both audiences. Core Client routes include welcome/login/invitation/signup/onboarding/profile/KYC/security/PIN, account/security/recovery, workspace switcher, home/member, Community, Finance, Grow, notifications and settings. Admin adds workspace, staff onboarding, invite/join, Community, KYC review, approvals, audit, Finance, Grow, notifications and settings. The full route file inventory is in each app’s `app/` tree; route presence alone does not prove the control is wired to a backend workflow.

| Evidence set | Screenshot-to-screen mapping | What it proves / does not prove |
| --- | --- | --- |
| [`2026-11-11_e2e-verification`](../../../_local/evidence/screenshots/mobile/2026-11-11_e2e-verification/README.md) | Client: Home, Finance, Grow, Community, Members, Updates, Settings, Notifications, Workspace in light/dark. Admin: Welcome, Login/TOTP, Workspace, Home, Community, Finance, Grow, Settings, Notifications; Group Leader Members/Requests/placement; CBO Admin KYC document and review. | README reports successful sign-in, scope selection, placement approval persisted with audit, and synthetic KYC review with audit. Finance/Grow at this date show unavailable states; these images predate later Grow implementation. Updates truthfully says no Client Updates API. |
| [`2026-11-16_grow-tabs`](../../../_local/evidence/screenshots/mobile/2026-11-16_grow-tabs/README.md) | Client Goals/Rotations/Invitations and Admin Programs/Invitations/Escrow, each light/dark; Client home wallet and Settings theme captures. | Rendering and synthetic fixture state only. KES 1,000 is audit-linked synthetic seed credit, not a Daraja deposit. No invite response, contribution payment, payout, refund or provider transaction is proved. |
| [`2026-11-16_daraja-status-query`](../../../_local/evidence/screenshots/mobile/2026-11-16_daraja-status-query/README.md) | Client Settings with Sign out, then welcome/sign-in after API logout. | Sign-out verified. The withdrawal owner’s password/TOTP was unavailable, so status query was not submitted. No provider transaction or ledger mutation. |
| [`2026-11-11_native-journeys-followup`](../../../_local/evidence/screenshots/mobile/2026-11-11_native-journeys-followup/README.md), [`2026-11-11_executive-appointments`](../../../_local/evidence/screenshots/mobile/2026-11-11_executive-appointments/README.md) | Separate Client/Admin audiences, onboarding and account class, workspace changes, invitation/appointment/demotion/reappointment states. | Earlier journey evidence; device journey content does not establish the newest app build or finance settlement. |
| [`2026-11-04_202659_samsung-client-admin`](../../../_local/evidence/screenshots/mobile/2026-11-04_202659_samsung-client-admin/README.md) | 67 valid captures / 45 registered route entrypoints from an older source bundle. | Historical diagnostic coverage. Some routes were unavailable then, and the evidence is not current completeness evidence. |

The device repository records current Client/Admin Grow tabs in both themes. Successful current-build native onboarding, invitation acceptance/rejection, workspace switch with multiple scopes, payment-to-escrow-release, withdrawal/reversal and MGR completion remain unverified in the evidence reviewed.

## Domain readiness audit

### IAM, sessions and onboarding

**Present:** FastAPI-owned invitation signup, legal consent snapshots, email verification, profile, optional KYC, TOTP, recovery-code acknowledgement, mandatory Wallet PIN, explicit summary activation, returning password/TOTP login, refresh rotation, own session management, logout, workspace switch, identity linking and photo-ID manual factor recovery. Tests and current mobile routes cover these surfaces. API audiences are server-declared; actual resource scope is resolved before permission checks.

**Open:** device proof for the newest login/refresh/workspace routes; account enumeration/rate-limit/abuse testing; lost-factor review staffing and evidence retention; first-admin break-glass/revocation/reactivation; reauthentication and recovery rehearsals; current security review of session rotation, TOTP, photo-ID evidence, identity linking and replay/concurrency paths. These are high-impact areas and cannot be certified by route existence or graph analysis.

### Organizations, Community and role enforcement

**Present:** persistent hierarchy, memberships, scoped assignments, Executive appointments, executive demotion, invitations, placement requests/decisions, membership approvals/ending, scoped people/staff reads and lifecycle blockers in services. Client Community is privacy-filtered and Updates lack a Client contract, which the UI explains.

**Gap:** the public OpenAPI `Community` tag contains 11 operations, including reads, staff revoke, executive appointment/demotion, membership end and approval/placement decisions. It does not contain a complete Branch/CBO/Group organization CRUD/archive/contact/document route set. The domain registry marks Organizations `planned`, even though journey routes call its services. Resolve this boundary and expose/verify required operations before representing Admin Community as complete. Preserve `409` lifecycle blockers and archive/decommission; never add hard-delete behavior for wallets, financial history, leadership or legal records.

### Audit and notifications

**Present:** append-only audit service, scoped Admin audit reader, caller-owned transaction boundary, allowlisted audit details, in-app inbox, transactional outbox, encrypted email delivery payloads, bounded leases/retries/dead-letter, Resend provider and signed webhook digest records. A source inventory and conformance test track literal and dynamic audit writer calls. Sensitive KYC denial is generic and audited without attacker-controlled notification.

**Gap:** `audit-notification-catalog.json` says `recipient_channel_policy_complete: false`; 32 dynamic writer expressions need resolution. For each consequential transition and denial, still map actor/audience/scope/resource, audit action, privacy-safe details, recipients, inbox text, email template, channel preference, idempotency, retry, failure behavior and named tests. Prove event/outbox atomicity, recipient isolation, bounce/suppression handling, redrive permissions and high-risk alerting. The evidence inspected supports in-app plus email as implemented channels; no app code was found registering a real Expo push token or server push-delivery contract. Do not describe push as live. In-app is the durable source; provider acceptance is not delivery proof.

### Compliance and KYC

**Present:** current legal document and consent contracts, optional private KYC upload/re-encode/encryption, scoped reviewer reads, review decisions and audit. Current device README reports review of a synthetic test image. KYC does not gate activation or grant authority.

**Gap:** legal effective-date/publication approval and production consent operation; KYC reviewer policy, retention/deletion, privacy access monitoring and legal basis; verified photo-ID recovery evidence handling; denial policy and audit/notification completeness across all KYC endpoints. The private access-denial path has a named test; do not infer all compliance decisions are covered from that one closure.

### Finance and provider integrations

**Present in source/contracts:** KES ledger/holds/reconciliation; quote/request/approval; member and organization internal transfers including multi-destination split/bulk allocation; deposits; withdrawals and configurable fee/approval policy; M-Pesa STK/B2C/status query/reversal intents and callbacks; own-wallet account reversal; finance notifications/audit. Approved business rules in current design docs include zero internal fee, configurable withdrawal fee, no direct M-Pesa transfers except deposit/withdrawal, and owner-requested reversal with full original debit restoration only after confirmed provider result.

**Unverified:** no end-to-end provider settlement has been demonstrated in current evidence. The latest Finance runbook says no physical STK prompt/settlement and no B2C payout in its verification pass; the latest Grow tracker says no provider transaction was sent. Older local notes mention pending STK/B2C state and HTTP 503 callback attempts, but those are historical observations, not a fresh provider status query. There is no current verified reversal result or statement reconciliation. Validate callback reachability/authenticity/freshness/correlation, duplicates, delayed/contradictory events, settlement, refunds/reversals, reconciliation, ledger balance and alerting in Daraja sandbox before claiming the integration works. Do not use production funds for this verification.

**Contract residue:** the generated OpenAPI still exposes nine legacy `/finance/contributions` operations and `uvse-mobile/packages/api/src/finance.ts` still contains the old contribution API client methods/tests. The current Grow UI tracker says old contribution controls were removed from Finance, but old API methods and routes remain. Confirm there are no active UI callers; then deprecate/quarantine the old aggregate API with an explicit migration plan, rather than silently retaining a second contribution path.

### Grow programs, contributions, escrow and MGR

**Present in latest tracker/OpenAPI:** Client and Executive proposal paths; scoped Admin approval; fixed and matched-per-participant targets; member participation request/suggestion/invitation response and Admin assignment; partial cycle payments; per-member due amounts and reminders; deadline extension request/decision; recurring weekly/monthly cycle preparation and confirmation; pre-start opt-out; MGR proposal/approval, immutable recipient order, round progress, restart/stop; restricted Branch escrow; reconciliation; dual Branch custodian + goal-owner Admin payout/refund approval; payer-source refund behavior. Current Client/Admin Grow tabs are in both themes.

**Open:** latest tracker still marks “matching and broader cross-organization enrollment” open despite reporting matched assignment mechanics; resolve the difference between implemented target arithmetic and the user journey for invited members matching versus paying down an existing target. Welfare-specific privacy/purpose contract is explicitly not implemented. No contribution payment → escrow reconciliation → two approvals → beneficiary payout/refund was completed on-device or with Daraja (these are internal ledger flows and must not be sent directly through M-Pesa). Recurring scheduler activation, cycle reminder scheduling, interruption/fault injection, cancellation/late-deadline semantics and fresh Admin release/reconciliation UI verification remain. No broader loans, savings, fixed deposits or investment products are implemented in Grow; keep them unavailable until designed and reviewed.

### Support and customer operations

**Status: absent in the FastAPI runtime.** There are no Support routes, tickets, customer replies, queues, SLA worker, agent assignment or Support Ops role in the current OpenAPI/runtime. Manual factor-recovery review is a narrow security workflow, not a Support case manager. The API source has a planned Support category module only. Cached `.pyc` files under that module retain remnants of a removed legacy-category pilot, including a legacy read-only connection name; there is no tracked Python implementation or registered route. Do not execute this bytecode. Produce clean release artifacts from tracked source and ensure no legacy bridge/database variable is packaged.

The legacy Django repository contains reference support/finance/notification logic, but it remains reference material only and is not acceptable as a runtime shortcut. Decide whether production support is handled by an external staffed process initially or must be built into UVSE before launch.

### Web and shared UI repositories

- `uvse-web/apps/client` and `/admin` currently render “Web migration in progress” shells. Their only bridge calls `/health/live` and returns a minimal status. No login, audience session, consent, finance, community, notifications or support journey is wired to FastAPI.
- `uvse-web/README.md` and `docs/architecture/backend-integration.md` say Django remains source of truth and propose Django gateway/cutover behavior. This conflicts with the accepted architecture: FastAPI owns the new product API and `undugufcms` is reference-only. Although the current web shell does not call Django for business operations, the docs can mislead implementation or deployment owners. Replace them before a web integration PR.
- `uvse-mobile` uses its existing UI kit and local design tokens; NativeKit is deferred and has no app consumer. `uvse-nativekit` itself labels its Expo/React Native prerelease pairing unverified. Do not integrate it into release-critical mobile screens without a separate compatibility/accessibility/device verification phase.
- `uvse-design-tokens` is a separate private package and the web uses it; mobile still has a local package derived from it. Define a controlled package/version adoption plan to prevent theme drift.
- `uvse-surfacekit` is a README-only plan; `surfacekit` is generic and has no identified UVSE consumer. Neither is currently a product business-flow dependency.

## Security threat model and review focus

| Threat / boundary | Existing control evidence | Required production proof |
| --- | --- | --- |
| Admin/Client audience crossover or role escalation | Fixed server-side audience dependency; separate identities; scoped authorization backend; selected workspace is not authority. | Negative tests for every route family, stale/revoked role, wrong audience/session purpose, linked identity, altered scope IDs and concurrent grant revocation. |
| Cross-tenant or descendant-scope data leakage | Organization ancestry and scoped permission checks; privacy-filtered Client member directory; hidden target scope on denied KYC asset read. | Enumerate each read/write/search/export and assert exact descendant boundary; test same-ID/not-found response equivalence and revoked membership. |
| Financial replay, duplicate callback, double approval or partial posting | Idempotency, balanced journal, holds, reconciliation, dual escrow approvals, append-only audit/outbox; focused tests reported. | Full disposable Postgres concurrency/fault-injection suite; provider callback replay/mismatch; cross-approval actor independence; rollback across journal/audit/outbox/notifications. |
| Credential/session theft and MFA recovery abuse | Password/TOTP, refresh rotation/reuse detection, own-session revoke, photo-ID review, fresh-TOTP scope switch, SecureStore rules documented. | Deep Security scan or equivalent independent review, native race/replay tests, recovery reviewer separation, rate limits and user-alert policy. |
| KYC/photo-ID exposure | Private encrypted object handling, bounded image re-encode, scope-bound reads and audit. | Production key management/rotation, access alerting, retention/deletion and backup policy, least-privileged review operators, incident response. |
| Audit tampering or missing event | Append-only storage/triggers; audit effects share command transaction; restricted fields. | Verify DB runtime role cannot disable triggers/DDL, backup immutability, export integrity, denied-action catalog and event completeness; rehearse restoration. |
| Notification leakage, spoofing or silent failure | In-app recipient/audience scope; encrypted email payload; signature/freshness checks; retry/dead-letter. | Complete recipient/channel matrix; safe templates; sender/domain/webhook secrets; bounce/suppression and redrive operations; monitoring; verify no raw PII/secrets in logs. |
| Provider callback forgery/ambiguity | Capability/correlation/freshness design and digest-only event persistence in docs/tests. | Public HTTPS endpoint, provider credentials isolation, replay tests, callback path redaction in ingress logs, sandbox receipt and settlement evidence. |
| Operational lockout / emergency override | One-shot bootstrap is attributed and locked. | No documented full break-glass or verified MFA/PIN reset process; establish two-person approval and audit trail without force/reset flags. |
| Legacy runtime reintroduction | Tracked API architecture says independent FastAPI ownership; current mobile README says no legacy endpoints/tables at runtime. | Correct contradictory web/docs; scan packaged artifacts/config for old API URLs, Django auth/table dependencies and stale Support bytecode before release. |

This review did not establish a specific exploitable vulnerability. The missing automated Deep Scan and Daybreak access mean security assurance is incomplete. Finance, auth/session, compliance and audit changes require independent security review before release.

## Prioritized production readiness checklist

Priority definitions: **P0** blocks any production money/account launch; **P1** blocks complete role/workflow production claims; **P2** blocks planned audience/product parity; **P3** cleanup and longer-term product maturity. `[x]` means source or test evidence is recorded, not that production operations are active.

### P0 — Production and financial-safety gates

- [ ] **Approve legal/product operating policy for pooled funds and money movement.** Define escrow custody and legal characterization, permitted uses, settlement/refund timing, dormant/unclaimed balances, member disputes/death/exit, fees/tax, role separation, MGR cancellation and applicable Kenya obligations. Do not market pooled contributions as a deposit, guaranteed investment or regulated escrow without counsel’s approval. **Evidence:** current tracker calls legal/product review a release blocker.
- [ ] **Provision production infrastructure without local/test secret reuse.** Name deployment target/region, API and worker service identities, managed PostgreSQL, encrypted backup/PITR and restore rehearsal, independent migration/runtime credentials, TLS/ingress/WAF, KMS/secret manager, log retention/redaction, availability target and incident/on-call ownership. Confirm the first-admin operator path and break-glass process.
- [ ] **Activate and monitor bounded workers only after environment approval.** Install contribution-cycle/reminder and email outbox systemd timer units on the approved host; use isolated production environment file; configure Resend sender/domain/webhook; configure alert destination and queue-age/dead-letter/failure dashboards. Prove restart/retry/disable/resume. Current unit docs say nothing is installed/enabled/started.
- [ ] **Run a complete Daraja sandbox verification.** Use the approved sandbox numbers and public HTTPS callback ingress to test STK initiation, customer prompt/authorization, callback confirmation and ledger credit; B2C withdrawal dispatch/status/callback/fee debit; owning-member reversal request/result and full original debit restoration; callback duplicate/mismatch/late result; reconciliation and statement. Capture request/provider/audit/journal IDs with redacted MSISDN. Never publish credentials or send production funds. No successful provider journey is evidenced yet.
- [ ] **Complete the API-wide audit and notification action policy.** Resolve the 32 dynamic call sites; cover every IAM/auth/session, invitation/onboarding, org/membership/executive, KYC/legal/recovery, Finance/provider/reversal, Grow/escrow, worker and Support action. For each, specify actor, scope, action/resource/outcome, safe metadata, transaction boundary, in-app and email recipients/copy, user preference, idempotency, retry, denial behavior and named success/deny/rollback tests. Make the catalog policy-complete and test recipient isolation plus outbox rollback.
- [ ] **Complete financial ledger and escrow release rehearsal on disposable PostgreSQL and current native builds.** Run member-to-member and organization transfers, split/bulk exact allocation, deposits, withdrawals, partial Grow payments, escrow reconcile, distinct dual approval, payout/refund, MGR full round and cancellation. Inject concurrent submissions, changed-payload replay, insufficient balance, revoked roles, partial failures and rollback. Verify journal/projection/hold/audit/outbox agreement after every state transition.
- [ ] **Establish support coverage before launch.** Either launch with a named, staffed and privacy-controlled external support process (including emergency payment dispute and account recovery) or implement API-owned scoped cases, assignment, customer replies, evidence, SLA/escalation, audit, notifications and least-privilege agent roles. A general Support workflow is currently absent.
- [ ] **Perform an independent security review.** Re-run an allowed managed Deep Scan or an equivalent reviewed scanner; independently review auth/session/recovery, tenancy, finance callbacks/idempotency, private KYC, audit immutability and notification secrets. Include negative and concurrency tests. The failed Deep Scan attempt has no findings and cannot be counted as a pass.

### P1 — Complete role and operational workflows

- [ ] **Expose and verify organization administration contracts.** Add/complete scoped Branch/CBO/Group list/search/create/read/update/archive/decommission/contact/document routes, safe blockers (`409`), child scope and role-target matrix, invitation list/resend/revoke, assignment/grant lifecycle and membership transfer/suspension/reactivation/ending. Ensure UI persistence, error recovery and audit. Do not permit hard deletion of financial/legal history.
- [ ] **Sign off exact role/scope matrix in executable tests.** Cover Foundation Admin authorized descendants only; Branch Admin exact Branch subtree; CBO Admin exact CBO/child Groups; Group Leader own Group; Client Member own CBO/optional Group and own-group directory; Executive as Client member only; no Member capability on Admin persona. Include wrong-tenant, wrong-ancestor, self-approval and revoked assignment cases.
- [ ] **Finish first-admin lifecycle.** Keep current one-shot attributed CLI; document verified operator identity, dual control, grant revocation/reactivation, admin-factor reset, emergency recovery, database restore and post-incident evidence without bypassing the singleton safeguard.
- [ ] **Finalize KYC and photo-ID recovery governance.** Set legal basis, allowed document types, reviewer role/independence, access logging/alerting, retention/deletion, encryption-key rotation, rejection/appeal, retry limits, SLA and case escalation. Test after reviewer revocation and account identity changes.
- [ ] **Exercise audit, inbox and email operations.** Test inbox ordering/read/archive, recipient/audience isolation, transactional enqueue, duplicate idempotency, Resend sent/delivered/bounce/complaint/suppression, safe redrive and user notification preferences. Confirm delivery state wording does not imply email was read.
- [ ] **Complete native and invitation journeys on the current Samsung build.** Client/Admin onboarding; returning login/TOTP; invitation accept/decline/revoke; multiple-workspace switching; session revocation; placement, Executive appointment/demotion; Grow invitation/matching, extension, recurring opt-out, MGR order/restart/stop; notifications and Settings. Capture light and dark states plus failure paths. Screenshots must reference matching source/build and distinguish seeded wallet funds from real provider settlement.
- [ ] **Resolve Grow product states.** Reconcile matched-target mechanics versus open “matching” tracker status; write acceptance examples for fixed target, multiplier/matched enrollment, paying against existing target, cross-organization participation, welfare privacy, late deadline, cancel/extension, completed goal beneficiary payout and payer-source refund. Verify per-cycle participant snapshots, reminder cancellation, scheduler idempotency and exact branch/owner approvals.
- [ ] **Resolve legacy aggregate contribution route.** Confirm no active Finance UI callers, document data/history treatment, deprecate old route/client methods and generated contracts in a versioned migration, and ensure all new contribution work is exclusively in Grow.
- [ ] **Complete platform dependency/security review.** Re-run current lockfile advisory scans for each deployed workspace, triage inherited advisories, inspect Expo/native compatibility, confirm signing configuration and produce reproducible release artifacts. Current audit notes for mobile are dated 3 November and are not current dependency evidence.

### P2 — Future audience and product parity

- [ ] **Build web Client/Admin parity only after the mobile/API contracts stabilize.** Define separate secure BFF sessions (HttpOnly/Secure/SameSite cookies, CSRF protection), audience-bound login and logout, scoped server-side API calls, OpenAPI-generated clients, privacy-safe errors, inbox and operational workflows. The web apps are currently shells; health only is not parity.
- [ ] **Replace contradictory web migration docs.** State FastAPI owns new UVSE runtime data and `undugufcms` is reference-only. Remove instructions to route live auth or unsettled work through Django; preserve legacy material only with an explicit historical/superseded label.
- [ ] **Implement future Grow financial products only after product/risk review.** Savings, fixed deposits, loans, investments, guarantors, disclosures, underwriting, statements, arrears and restructuring are not established by the current contributions/MGR implementation. Keep each product unavailable until its owned API, ledger, audit, notification, compliance and client/admin flow exists.
- [ ] **Decide whether native push is needed.** Current app dependency/mocks include `expo-notifications`, but no actual push-token registration/provider contract was found. In-app plus email are the implemented target channels. If push is required, define opt-in/preferences, token lifecycle, device targeting, privacy and failure semantics before implementation.

### P3 — Shared library and documentation maturity

- [ ] Decide whether `uvse-nativekit` stays standalone, is archived, or gets a separately gated integration proposal; do not duplicate/bulk-replace current mobile UI before Expo and accessibility acceptance.
- [ ] Establish one versioned source for design tokens and migration/test parity across mobile, web and reusable UI packages.
- [ ] Implement `uvse-surfacekit` only when web parity work is scheduled; it currently has no code package.
- [ ] Remove or prevent shipping ignored stale Python bytecode artifacts under the Support package; build deployment artifacts from clean tracked source and add a packaging check.
- [ ] Keep one current readiness dashboard/report. Mark old audit snapshots, logs and imported legacy specs clearly as historical/reference material.

## Documentation and evidence status register

| Document / evidence | Status | How to use it |
| --- | --- | --- |
| `uvse-api/docs/implementation/CONTRIBUTION_GROW_AUDIT_PROGRESS.md` (updated 16 Nov) | Best current status source for Grow, MGR, audit inventory and latest reported suite counts. Internally inconsistent older changelog entries remain. It says matching/broader cross-org work, welfare, device flows, worker activation and catalog policy are open. | Use its top-level status and dated latest entries; correct stale older tables/counts before release. |
| `uvse-api/docs/implementation/FINANCE_OPERATIONS_AND_RELEASE.md` | Correctly says **NO-GO** and sandbox/device proof is absent, but feature matrix is stale: it says MGR is not implemented even though current API/mobile tracker reports MGR routes/UI. | Retain no-go; update capability rows against current source before anyone uses it as a runbook. |
| `uvse-api/docs/operations/contribution-workers.md` | Current install procedure for systemd contribution and email timers; explicitly says units are not installed/enabled/started and alert destination/host are missing. | Operational source for worker activation, subject to deployment approval. |
| `uvse-api/docs/operations/first-admin-bootstrap.md` | Accurate for one-time reservation and lack of public bootstrap; stale lines say returning login/general recovery remain later, though routes/screens now exist. Its break-glass/admin-factor lifecycle gap remains valid. | Update lifecycle text; use only the one-shot bootstrap safety instructions until a complete operator process is approved. |
| `uvse-api/docs/implementation/audit-notification-catalog.json` and `tests/test_audit_notification_coverage.py` | Machine-checked source-writer inventory; the catalog itself states policy is incomplete and has 32 dynamic sites. | Continue as working source inventory; do not call it comprehensive coverage until audience/recipient/channel/test fields are complete. |
| `uvse-api/docs/architecture/finance-implementation-traceability.md`, `domains.md`, `api-audiences.md`, `decisions-independent-platform.md` | Contain older “not implemented/later phase” claims for MGR, finance, sessions, domains or Web audience, conflicting with current routes/tracker. | Historical architecture decisions may remain, but add superseded dates and link to current status. |
| `uvse-mobile/README.md` | Contains current onboarding/security/contract boundaries, but incorrectly says general lost-factor recovery is unavailable and some device/dependency notes are dated. | Update manual photo-ID recovery status, current screenshot proof and present dependency audit. |
| `uvse-web/README.md` and `docs/architecture/backend-integration.md` | Contradict approved platform ownership by describing Django as authoritative and proposing Django gateway/cutover. Current web code is only shell + health endpoint. | Replace before web API work or deployment. No Django runtime integration is approved. |
| `_local/docs/audits/uvse-user-journeys-audit.md` and `_local/docs/implementation/uvse-user-journeys-progress.md` | October/11 November snapshots; they predate current Finance/Grow completion and mobile routes. | Historical evidence only; keep this new report as current cross-repo readiness status. |
| `_local/docs/implementation/finance-grow-daraja-release-checklist.md` | Detailed and useful transaction acceptance criteria, but earlier rows call MGR absent and are pre-current Grow implementation. | Reconcile it with the 16 Nov API tracker; retain the unverified transaction scenarios. |
| `_local/docs/uvse/00_INDEX/*`, `_local/docs/uvse/05_*`, `_local/docs/uvse/06_*`, `_local/docs/uvse/09_*` | Imported/reference docs from another codebase (headers name Nane Platform/Naneware/UCFMS and describe that repository’s own implementation). Some proposed role, notification, support and audit patterns are reusable, but their “implemented” claims are not UVSE evidence. | Use only as requirements/reference inputs; keep FastAPI source, UVSE repo docs and UVSE evidence as truth. Update local index to state this boundary. |
| `_local/evidence/screenshots/mobile/2026-11-11_*` | Device evidence for onboarding, separate personas, community placement and synthetic KYC review; older than current Grow. | Supports only the exact described UI/state transitions; no money settlement. |
| `_local/evidence/screenshots/mobile/2026-11-16_grow-tabs/*` | Current Client/Admin Grow tab light/dark screen evidence, with Greek test fixture. | Rendering/seeded state only; not a payment or payout. |
| `_local/evidence/screenshots/mobile/2026-11-16_daraja-status-query/*` | Current Client logout/sign-in screen and server sign-out verification. | Does not prove status query, provider transfer, reversal or wallet debit. |
| Older API/mobile logs in `uvse-api/docs/implementation/` | Dated implementation evidence; results vary from 864/866/874 API tests and 104/94 vs 106/98 Client/Admin counts as later commits landed. Some full runs were interrupted. | Cite the newest explicit 16 Nov result only; keep each run tied to commit/hash and never combine counts. |

The `_local/docs/uvse` source-of-truth register describes a different platform, not this workspace. It is useful only as background input, consistent with the original request to reuse ideas from another codebase.

## Verification and release evidence register

| Area | Latest evidence recorded in repository | Audit interpretation |
| --- | --- | --- |
| API | 16 Nov tracker: 874 passed, zero skipped, xdist; Ruff, formatting, strict mypy, Pyright, architecture, lock, PostgreSQL migration upgrade and `alembic check` reported passed. | Not freshly rerun. Does not prove production settings, provider settlement or deployed workers. |
| Mobile | 16 Nov tracker: 16 test tasks, 9 lint tasks, 16 typecheck tasks, 9 builds and generated OpenAPI contract check passed; latest per-package counts recorded as Client 106/Admin 98/shared runtime 67/API client 71. On 17 Nov at mobile commit `0317f5c`, runtime, Client and Admin lint/typecheck passed; tests passed at 67/108/98 respectively. The focused welcome audience-copy test also passed, and the Admin dark welcome was recaptured on Samsung SM_A165F. | The 17 Nov run covers the three packages’ lint, typecheck and test scripts; it did not rerun workspace-wide build or generated-contract checks. Automated/UI evidence is not native auth or money-flow proof. |
| Native | Samsung SM_A165F screenshots include 11 Nov onboarding/login/community/KYC and 16 Nov Grow tabs + logout. | Evidence set is partial; no end-to-end payment/escrow/payout/reversal. |
| Provider | Test provider and callback unit/API coverage exists. No successful Daraja sandbox STK/B2C/reversal/settlement proof in latest tracker. | External flow release blocker. Older HTTP 503/pending notes are stale observations, not current status. |
| Email | Resend provider, encrypted outbox, webhook signature/freshness and delivery state model exist. No live test delivery is reported. | Delivery operational status unknown. Provider acceptance does not prove inbox placement or read. |
| Workers | systemd service/timer artifacts and read-only monitoring command documented. | Not installed or monitored; host, environment, alert route missing. |
| Security scan | Deep Scan failed to start; Daybreak advisory not granted. | No scan pass and no scan-generated findings. Manual source review only. |
| Production | API Finance runbook says NO-GO; no production ledger/provider/email configuration or launch evidence reviewed. | Correct release stance. |

## Ordered implementation/release plan

This is a gap-closing plan; do not rebuild capabilities already present in the current FastAPI/mobile source.

1. **Policy and ownership closure:** collect the inputs in [the separate readiness inputs document](uvse-production-readiness-inputs-needed.md); decide support-at-launch, operational control, legal custody/retention, sender/alerts and web timing. Correct the current contradictory docs.
2. **Release security baseline:** independent security review and scan; verify production auth/session, authorization/tenant isolation, KYC, secrets, DB roles/backups and break-glass procedures. Add missing negative/concurrency/fault-injection tests.
3. **Role and organization contract PR:** implement the missing exact-scope organization CRUD/lifecycle and permission endpoints; update mobile Admin Community action surfaces; test every role against allowed/denied descendant scope and lifecycle blockers.
4. **Audit/notification catalog PRs:** complete IAM/organization/compliance, Finance/provider, Grow/worker and Support action policy; add named recipient/copy/channel/rollback tests and no-leak checks. Keep inbox durable and email asynchronous.
5. **Operations PR:** configure and deploy bounded workers; establish Resend/Daraja callback ingress and alerting; add runbooks, dashboard/metrics, dead-letter/reconciliation procedures and restore/incident rehearsal.
6. **Finance/provider sandbox PR:** run verified deposit, withdrawal, status query, reversal and reconciliation end to end with sandbox parties; persist redacted evidence and reconcile all ledger/hold/journal/audit/outbox records.
7. **Grow escrow/device PR:** run fixed/matched and member invitation flows, installments, extension, recurrence/MGR, full-round funding, dual approvals, payout/refund, cancellation/restart on disposable PostgreSQL and the current Samsung build in both themes; include failures and screenshots tied to the exact commit.
8. **Support decision/build PR:** implement FastAPI-owned scoped case management or record a staffed external launch process and escalation boundary. Never proxy through Django.
9. **Fresh full release review:** run guarded PostgreSQL suite, Alembic migration/drift checks, full API/mobile/web checks, dependency audit, both apps’ release builds, native smoke tests, contract diff, Code Review Graph refresh/review and independent security review. Sign a go/no-go record only after every P0 is evidenced.
10. **Future Web parity:** after the API and mobile policies stabilize, implement separate Client/Admin BFF authentication, cookie/CSRF controls, generated contracts and role-specific journeys; add UVSE SurfaceKit only if adoption is approved.

## Production exit criteria

Production approval requires all of the following, with immutable evidence tied to the release commit:

- Every active role journey has an explicit state contract, scoped authorization test, denial test, audit/notification policy and recovery path.
- Money commands and callbacks are idempotent, balanced, replay-safe, concurrency-tested and reconciled; payout/refund segregation and reversal semantics are independently reviewed.
- Audit is append-only, action-level complete for approved scope, redacted, backed up and operationally queryable. Notification recipients are correct; queue failures alert; email status never overstates delivery.
- KYC and photo-ID recovery have approved privacy, reviewer, retention and deletion controls.
- Workers, provider callbacks, Resend, database backups, monitoring, paging and incident procedures are deployed and rehearsed.
- Client/Admin native journeys are tested on the release build. Web and future products are either launch-ready or visibly disabled without legacy fallback.
- The Deep Scan or equivalent independent security review has actually completed; all material findings are fixed or formally accepted by the accountable risk owner.
- Legal, finance operations, security and product owners sign the launch decision.
