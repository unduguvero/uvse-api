# Phase 4A profile and evidence revisions (historical review draft)

At the time of this Phase 4A review, full KYC/security/activation were separate increments. Independent architecture and test/security review completed after account limits were lifted. Two native data-loss findings were reproduced and fixed: monotonically accept current server state versions and disable profile editing while save/reload is pending. This dated scope snapshot does not imply full Phase 4 or release approval.

`iam/profiles` owns first/optional-middle/last name, international phone syntax and optimistic revision. Email remains immutable through this API and comes from Identity. Phone is profile contact data, not verified-phone evidence. The writer checks the real pending onboarding actor/session/audience/security version, verified contact and current legal evidence, retains caller-owned transaction boundaries and appends safe audit/outbox references. Exact repeated PUTs of the immediately preceding write reuse the revision/effects; conflicting stale writes return409.

`0004_profile_onboarding` owns `uvse_profile` and `uvse_onboarding_progress`. Profile writes are serialized against session revocation and identity restriction and recheck the database clock after blocking owner-record locks. Late write failure rolls back profile/audit/outbox even if the caller catches it.

In this review snapshot, `iam/onboarding/service.py` derived a monotonic revision from implemented contact, current legal references/exact consent and profile revision. A read synchronized changed evidence under legal-publication/identity/session locks; unchanged evidence kept the same version. KYC/security/assignment owners still needed to extend this evidence set before confirmation was implemented.

GET/PUT `/api/v1/onboarding/{audience}/profile` derive the subject solely from the bearer. PUT accepts names/phone and `expected_revision`; extra email/user/role fields are rejected. The review snapshot's state response included `state_version`, implemented gates, allowed actions and the safe own profile. At that point only the profile capability was enabled; a saved profile pointed to `verify_totp` as the next missing stage without advertising an implemented TOTP action.

Setup orchestration acquires the shared legal-publication lock before identity locks so consent, verification, resume and profile/state commands agree on lock order. The public Compliance contract supplies exact current consent snapshots; domain code does not import Compliance's private models.

Client/Admin use regenerated actual OpenAPI types and shared existing controls for save/resume/correction. The provider's operation-generation guards still fence stale profile responses after removal/account switch. Profile input uses an explicit international number with a leading country code; no region is silently inferred. Security/home/activation remain unavailable.

Verification must include migration drift/upgrade, scope/subject negatives, stale revisions, exact retry, late rollback, real lock-wait expiry, parallel same/different writes, native payload/edit/resume and the full repository check sets. Device/native assembly, independent review and remaining Phase 4 owners are not implied by component tests.

## Current business profile editor — 2026-11-20

The Client/Admin Settings profile editor updates the authenticated user's own
name and phone through `PUT /api/v1/client/profile` or
`PUT /api/v1/admin/profile`. The route requires a live business session for
that audience and the caller's expected profile revision; it cannot change the
identity email, role or scope. Updates keep the caller-owned transaction and
write audit/outbox evidence. The mobile editor is a BottomSheet with fixed Save
action and reloads the resulting revision after success.

## Current onboarding evidence and KYC — 2026-11-21

The later onboarding implementation now includes KYC status and revision in
the evidence digest used to derive `state_version`; submitting, replacing,
removing or reviewing KYC evidence can therefore invalidate a previously read
summary. KYC remains optional and is not an activation gate. Final summary reads
the current KYC document types, while activation locks and rechecks the KYC
snapshot and the submitted `state_version` before recording completion.

The current KYC contract requires a typed National ID or passport number when
an identity set is submitted, with evidence matching the selected document
type. A KRA PIN and certificate may be supplied together or omitted together;
partial pairs are rejected. Authorized reviewers manually attest to checking a
supplied pair in the official KRA PIN Checker. The API makes no KRA registry
request. See [complete onboarding](complete-onboarding.md#private-kyc-and-notifications)
for accepted image/PDF sets, scanner and encryption behavior, reviewer scope,
and upload-capacity limits.
