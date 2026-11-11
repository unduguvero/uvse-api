# Canonical onboarding policy contract

**Implemented in Phase 1:** `domains/iam/onboarding/contracts.py` provides pure typed contracts and policy calculations. **Not implemented:** onboarding tables, HTTP routes, identity/assignment resolution, activation or provider delivery. No endpoint is implied by this document or by the planned-domain catalog.

## Evidence and readiness

A future authenticated service constructs `OnboardingState` from authoritative FastAPI-owned records for exactly one user. It must never deserialize a request into this internal state. `OnboardingGates` contains strict booleans for:

1. Verified email.
2. Acceptance of the current effective Privacy Policy.
3. Acceptance of the current effective Terms of Service.
4. Complete server-validated required profile.
5. Verified TOTP enrollment.
6. Acknowledged recovery codes.
7. Configured Wallet PIN, owned by the standalone IAM `wallet_pin` capability.

Current legal evidence must match the exact effective published document ID, version and content hash and retain acceptance timestamps. The booleans summarize that authoritative comparison; they do not implement it. PIN configured means a valid independently persisted IAM `wallet_pin` credential under the configured backend policy, not a locally completed screen. IAM is the single writer for PIN hashing, verification, attempts/lockout, protected change and recovery; the initial policy defaults to six digits. This mandatory capability must operate without Finance wallet provisioning or financial transactions. Finance may later consume the public IAM verification/step-up contract without creating a duplicate PIN store. Verified TOTP means the server verified enrollment, not merely generated a QR code.

`calculate_status(state)` returns `state_version`, gates, informational `kyc_status`, missing gates, readiness, completion, `allowed_actions` and `next_action`. Missing gates are ordered email → legal documents → profile → TOTP → recovery acknowledgement → PIN. Actions are navigation hints and confer no permission or transport authorization.

All seven KYC states are nonblocking: `not_submitted`, `skipped`, `submitted`, `pending_verification`, `verified`, `needs_changes`, `rejected`. Submission/rejection must not add a hidden access or assignment gate. No unrelated manual Member approval gate is part of this policy.

## Summary and confirmation

`build_summary` accepts explicit safe personal/account display fields, both accepted legal-document snapshots, document-type labels, and the same authoritative state. It exposes the product audience, invited role, organization/scope, assignment and invitation identifiers; email, full name and phone; legal titles/versions/timestamps/document IDs; KYC state; security readiness flags; and edit/navigation hints. The document IDs must resolve through an authorized reader of the immutable accepted snapshot. No arbitrary metadata, private document URLs or credential fields are accepted.

The future service must fetch summary fields, current legal evidence, assignment/invitation context and readiness from one consistent authorized snapshot. Returning an allowlisted field is not an ownership check. This Phase 1 builder cannot verify that caller-supplied display values belong to the state and must not be installed directly as an untrusted request handler.

A confirmation request contains only:

```json
{"state_version": 7, "confirmed": true}
```

Additional properties such as `complete` or `gates`, nonboolean consent and nonpositive/noninteger versions are rejected. `validate_final_confirmation` rejects a mismatched version (`stale_state_version`), absent explicit confirmation (`confirmation_required`) or any missing required gate (`missing_required_gates`). These are domain error codes, not operational HTTP status contracts yet.

Completion is derived only when every required gate is true and the persisted `confirmed_state_version` equals the current `state_version`. Merely supplying a historical confirmation or setting a completion flag cannot bypass missing evidence. The pure validator neither changes state nor grants a session.

## Required persistence integration

Phase 4 must implement an atomic, idempotent application service:

1. Resolve authenticated identity, restricted continuation purpose and authorized assignment/invitation context; lock the current onboarding row or use an equivalent compare-and-swap.
2. Refresh all gates from authoritative records, including current effective legal publication; reject a stale summary version.
3. Validate explicit confirmation using the canonical policy.
4. Persist confirmation/completion and permitted assignment activation in the same transaction as audit/outbox records and the command's idempotency result.
5. Establish the eligible Client/Admin session only after the transaction commits; resolve a live Admin workspace before redirect.

Every readiness-relevant or summary-visible edit increments the version, including profile corrections, security changes, KYC summary updates and effective legal changes. Pure KYC state never changes eligibility, but a changed summary still requires the user to confirm the version actually shown. Publication changes must invalidate/rederive current legal consent even if no onboarding-row edit occurred. Concurrency tests must cover profile/legal/security changes racing with confirmation and duplicate retries.

Do not include passwords, PINs/hashes, TOTP seeds/codes, recovery-code values, invitation proofs or access/refresh tokens in summary, logs, audit or outbox. Production legal content and delivery credentials require explicit configuration; development fixtures are not approved legal publications.

## Verification boundary

Focused tests cover all KYC states, each missing mandatory gate, strict confirmation requests, stale/future confirmation versions, completion derivation, restricted-purpose audience denial and safe summary fields. They do not demonstrate working email verification, TOTP replay prevention, secure PIN hashing/lockout, private uploads, legal publication, activation, native UI or web parity. Those require real persistence, negative/concurrency tests and actual consumer journeys in subsequent phases.
