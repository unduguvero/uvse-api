# Community and lost-factor recovery design

## Intent

Provide role-scoped community information and actions in the native Client and
Admin apps, and provide an auditable route for a member who has lost their
authenticator and all recovery codes. The FastAPI service remains the only
runtime authority and persistence owner.

## Goals

- Client Community shows the member's own CBO, optional Group, membership state,
  privacy-limited active Group directory, and only real addressed invitations.
- Admin Community presents tabs/actions by the active assignment and relies on
  server authorization for every object and mutation.
- Destructive organization and membership operations return meaningful blockers
  and use archive/decommission paths where records must be retained.
- Lost-factor recovery accepts verified photo-ID review as the identity proof,
  without treating email alone, optional KYC status, or a Client/Admin persona as
  proof of identity.
- Recovery never issues an ordinary business token until new MFA is established.

## Non-goals

- Publishing phone numbers, email addresses, identity documents or other profile
  fields in the member directory by default.
- Making KYC approval an onboarding, authorization or login gate.
- Allowing a Group Leader to create Groups, approve CBO admission, change CBO
  leadership, or grant stronger authority.
- Using Django tables, endpoints, authentication or compatibility adapters.

## Approaches considered

1. **Role-aware UI over existing contracts only.** Fastest, but several requested
   controls have no API and would become false or disabled interactions. This is
   insufficient as the target behavior.
2. **Add scoped FastAPI contracts before enabling each control (selected).**
   Implement read surfaces first, then invitation/placement and organization
   lifecycle commands with locked authority checks, audit/outbox effects and
   blocker responses. Mobile renders only operations with a real API contract.
   This takes more increments but keeps the UI truthful and tenant-safe.
3. **Reuse the existing KYC state as recovery approval.** Rejected because KYC is
   optional and its business purpose is not proof that a person may replace MFA.
   Recovery ID evidence needs an independent case and reviewer decision.

## Security decisions

- A user who has lost the TOTP factor and all issued recovery codes may request
  recovery through their previously verified email, but the start response is
  generic. Email possession only locates the case and enables notices; it does
  not authorize factor replacement.
- A recovery case requires a private photo of a government-issued photo ID,
  manual identity comparison by two distinct authorized Platform Admin
  operators, a reason code, and a recorded evidence reference. Neither operator
  may be the subject. The image is encrypted at rest, private to the case, and
  erased when the final decision is recorded; only non-sensitive case metadata
  and the evidence reference remain in the audit trail.
- Approval creates only a short-lived restricted factor-recovery continuation.
  The user must prove the current account password and verified email, enroll and
  verify a new TOTP factor, acknowledge newly issued recovery codes, and
  re-establish Wallet PIN before an ordinary business session is issued.
- Approval revokes every existing session and refresh family, invalidates prior
  factors/recovery bundles/proofs, increments the identity security version,
  sends security notices, and records immutable audit/outbox evidence. Denial
  grants no continuation. Email-only, one-reviewer, administrator self-approval,
  direct session issuance, and KYC-status shortcuts are prohibited.
- Mobile bottom tabs follow the user-selected order: Home, Finance, Grow,
  Community, Settings.

## Delivery order

1. Community read API and Client My Community/Group Members tabs with a strict
   allowlist and explicit no-Group state.
2. Client invitation inbox/respond contracts for invitations addressed to the
   authenticated identity.
3. Role-target permission matrix and Admin descendant search/detail/list
   surfaces.
4. Admin organization, membership, assignment, invitation, approval and
   lifecycle commands, each with exact ancestry checks, audit, blocker and
   concurrency tests.
5. Role-specific Admin Community workflows and Client invitation screens.
6. Dedicated photo-ID recovery case, two-person review, restricted continuation,
   new factor enrollment and expiry/revocation controls.
7. Android Client/Admin verification in light and dark themes with an isolated
   QA identity and screenshot evidence.

## Open operational details settled by implementation

- Photo-ID evidence is requested only for a lost-factor case and is not attached
  to a KYC decision.
- The photo is limited to a government-issued national ID or passport image;
  document numbers are never copied into audit/event payloads.
