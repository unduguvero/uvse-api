# Invitation signup and restricted continuation

Phase 3 adds a new, FastAPI-owned invitation-only API and the first native client/admin integration. These are setup journeys; profile, optional KYC, TOTP, recovery codes, Wallet PIN, exact-version summary and atomic activation remain Phase 4. Credentials plus TOTP business login, refresh and workspaces remain Phase 5. No Django endpoint, authentication key, table reader, proxy or compatibility facade is used.

### Current invitation verification behavior — 2026-11-20

For new invitation registrations, the proof is issued to a specific recipient
email and registration accepts that same address. Possession of the
single-use recipient-bound proof marks the identity email verified during
registration; the standard join flow does not send or request a second email
verification code. The separate verification machinery retained in the Phase 3
schema is not part of this onboarding step. The new-password minimum is eight
characters; existing passwords remain valid for login.

## Ownership and composition

| Owner / source | Implemented responsibility |
| --- | --- |
| `api/journeys/contracts.py`, `router.py`, `application.py`, `transport.py` | Versioned DTOs, trusted HTTP composition, one transaction per command, sanitized errors and no-store responses |
| `iam/invitations/` | Audience/recipient/role/scope binding, durable issuing authority, digest-only proof, rotate/revoke/expire/accept |
| `iam/registration/` | Immutable safe retry receipt; no password or bearer response storage |
| `iam/credentials/`, `iam/sessions/` | Argon2id and digest-only, restricted opaque continuation; live account/version/audience/purpose checks |
| `iam/verification/` | Contact-bound HMAC proof, bounded attempts/cooldown/expiry, single-use server evidence |
| `organizations/contracts.py`, `service.py` | Public proof-bound pending enrollment, actual hierarchy and role/scope permission checks |
| `compliance/` | Approved immutable legal versions, current pointers, exact explicit consent, attributed operator publication |
| `notifications/delivery/`, `integrations/email/` | Encrypted transactional mail queue, safe delivery status, fenced dispatch, local sink/TLS SMTP |
| `infrastructure/security/` | Context-bound Fernet/HMAC protection and persisted rate windows with bounded cleanup |

`0003_invitation_signup` adds eight explicitly owned tables: legal document, current legal pointer, consent evidence, invitation, registration receipt, email verification challenge, email delivery and rate limit bucket. Existing Phase 2 identity, credential, grant, placement and session tables remain authoritative. Migrations do not seed production legal text or active authority. PostgreSQL triggers reject UPDATE/DELETE/TRUNCATE of legal documents, consent and registration receipts; runtime users must not own DDL.

The HTTP application composes concrete domain providers with a shared SQLAlchemy session. Cross-domain domain code uses public contracts. A valid, locked invitation supplies a transaction-bound placement capability; no fake business actor/session is constructed for anonymous signup. Enrollment remains pending.

## Canonical Phase 3 state

Invitation lifecycle: `pending → accepted` or `pending → revoked`; pending rows whose server expiry has elapsed are presented as `expired`. Reissue/resend of a pending/expired invitation rotates its proof, increments revision, cancels prior queued mail and sets a 72-hour expiry. Consumed/revoked invitations cannot be reissued. Resend deliberately replaces the old link rather than retaining a recoverable plaintext proof.

Proof resolution checks exact case-sensitive base64url proof, audience, expiry, live issuing identity/assignment/platform grant, current delegation permission and actual organization ancestry. The issuing session need not remain logged in. Registration rechecks authority after blocking waits. Group leaders invite members only within their actual group; organizational admins cannot grant a peer/platform role outside the explicit permission matrix.

Registration atomically creates the invitation-bound identity/password, exact current consent, pending placement and immutable receipt. The recipient-bound proof marks that same invited email as verified; registration does not issue a second email-verification challenge or mail. It then returns an onboarding-purpose session. A failed command rolls all those effects back while preserving rate budgets. Existing-account additional-placement acceptance is not exposed by this anonymous registration API; it needs the later authenticated business/step-up journey.

Setup readiness is orthogonal persisted evidence, with the next action selected in this order:

```text
current Privacy Policy AND Terms not accepted -> accept_legal
current legal accepted, recipient-bound invitation proof verified -> complete_profile
```

The email-verification challenge endpoints remain in the API for accounts
whose persisted onboarding state still requires contact proof; the standard
invitation flow does not present them after registration.

All Phase 4 capability flags are false. Contact proof alone never activates identity, assignment, membership or platform grant, and never issues business authority. Legal publication invalidates current-consent readiness without modifying historical evidence. KYC is informational and is never an authentication/activation gate.

Accepted-registration retries require the same idempotency key, keyed sensitive-request fingerprint and correct password. They create a fresh restricted bearer rather than storing/replaying its plaintext. A consumed invitation is only a receipt lookup; it cannot create a new placement. A pending user can resume with password and a persisted same-audience accepted invitation receipt, or the permanent first-admin reservation for Admin. An arbitrary pending identity/password is insufficient. Suspended/closed/active accounts cannot use this resume endpoint.

## HTTP contracts

`/api/v1` prefixes all routes below. Actual OpenAPI is generated by `create_app().openapi()`; mobile copies that artifact and regenerates its client types.

| Route | Authority / result |
| --- | --- |
| `GET /legal/current` | Public; both current approved document snapshots with id/type/version/hash/title/content/publication time; 503 until both exist |
| `POST /invitations/resolve` | Public rate-limited proof + audience; masked recipient and actual scope label; no raw proof/address in result |
| `POST /auth/register` | Invitation proof, audience, password, two explicit exact legal references; `Idempotency-Key`; 201 restricted continuation |
| `POST /auth/onboarding/resume` | Canonical email, password, audience; 200 restricted continuation; generic 401 on invalid proof/eligibility |
| `GET /onboarding/{audience}/state` | Same-audience onboarding bearer; current persisted state, verification metadata and disabled later capabilities |
| `POST /onboarding/{audience}/consent` | Restricted subject accepts exact current id/type/version/hash, `accepted: true` for both types |
| `POST /onboarding/{audience}/email-verification` | Restricted subject; new six-digit challenge, 10-minute expiry, five guesses, 60-second resend cooldown |
| `POST /onboarding/{audience}/email-verification/confirm` | Subject/audience/challenge/code binding; wrong attempts commit even on HTTP 400; no browser-supplied verified flag |
| `POST /auth/logout` | Revokes this restricted session only; 204 |
| `GET/POST /admin/invitations` | Live selected Admin business authority; explicit organization filter, bounded results / scoped creation |
| `GET /admin/invitations/{id}` | Current scope/role authority; safe delivery state and derived expiry |
| `GET /admin/invitations/{id}/history` | Same current authority; latest 100 immutable lifecycle events, no secret payload |
| `POST /admin/invitations/{id}/reissue`, `/resend`, `/revoke` | Same live authority, idempotency key and send budget; safe current invitation result |

Continuation fields: `access_token`, `token_type: Bearer`, `session_id`, `user_id`, `audience`, `purpose: onboarding`, `expires_at`, `next_action`. The token is an opaque 256-bit random proof, not a JWT. Only its digest is persisted. No login/refresh/business-session issuance endpoint exists in Phase 3. Admin management consumption tests seed business sessions explicitly; they do not prove an implemented MFA issuer.

Errors use `{error:{code,message,request_id}}`; invalid bodies produce `request_invalid` 422 without reflecting input. Proof/token endpoints are no-store. Subject budgets use the same canonical email normalization as credential lookup, including IDNA forms; socket peers are used instead of trusting forwarding headers. Peer denial stops new subject allocation. Run expired-window maintenance in the operations runbook.

## Threat controls and limits

- A supplied role/audience/workspace header grants nothing. Roles/scopes come from the invitation or selected live persisted business authority.
- Reissue/revoke/accept cancel old queued mail; proof rotation and server validation reject previously delivered links. Email cannot be recalled after provider acceptance.
- OTP digests are keyed and bound to subject/contact/audience/challenge. Expired, exhausted, replaced, consumed or contact-changed proofs fail closed. No email code substitutes for TOTP.
- Audit/outbox rows contain safe references; recoverable mail proofs are encrypted in a separate private payload and erased on terminal delivery states. Registration fingerprints use HMAC, not an offline-testable plain password hash.
- SMTP is at-least-once provider acceptance with a stable Message-ID. A process failure between provider acceptance and DB acknowledgement can duplicate mail; no exactly-once/final-delivery claim is made. Receipts/inbox/preferences remain Phase 6.
- Retain existing proof encryption/integrity keys until queued proofs and in-flight verification/retry windows drain. Automated multi-key rotation is not implemented. Key loss invalidates outstanding proofs; integrity-key rotation also changes rate/receipt fingerprints. Coordinate rotation through an attributed procedure rather than silently regenerating keys.
- Enforce HTTPS, trusted proxy configuration, request-size/concurrency controls and worker scheduling in deployment. Browser BFF cookie/CSRF policy is Phase 7; this bearer API does not install a web login.

## Native and future web boundary

`uvse-mobile` replaces the central legacy facade, generated Django DTOs, JWT/refresh transport and session provider with the actual new OpenAPI contract. New secure-storage keys do not reuse historical authority. Invitation proof case is preserved; audience-specific deep links carry it in a fragment. Existing branded entry screens/tokens/navigation are reused. Old route paths render explicit unavailable screens for profile/MFA/PIN/home/workspaces/finance/approvals/recovery/deletion and other nonmigrated features. Verification ends at a pending later-stage screen.

`uvse-web` is unchanged in this phase. Client and Admin remain the same two API audiences for future web parity; no third web audience, Django adapter or prematurely active admin workspace is introduced.
