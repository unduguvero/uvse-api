# Internal login-proof foundation

`iam.authentication.LoginChallengeService` persists a two-stage password/TOTP
protocol for active Client/Admin identities. It has no HTTP routes and never
constructs an `AuthenticatedActor`, creates an `IdentitySession`, chooses a
workspace, or selects an implicit business-session issuer. Pending identities
continue through the separate restricted resume/onboarding protocol.

The caller supplies a SQLAlchemy `Session` inside its own explicit transaction
and a configured `ProofProtector`. Commands never commit. Audit records and outbox
references belong to the same command savepoint as challenge/factor changes.
Only digests of random 32-byte URL-safe challenge/proof secrets are persisted;
issued `SecretStr` fields are excluded from representations. Audit/outbox contain
references and action names, never passwords, TOTP codes, seeds or issued tokens.

1. `begin(email, password, audience, request_id)` normalizes the email and locks
   the identity before verifying its current password. Only a currently active,
   activated identity with an existing verified, unlocked factor can start.
   The challenge captures identity security version and factor ID/revision.
   A successful password check returns only `LoginChallengeIssued`.
2. `prove(token, audience, code, request_id)` locks identity → challenge → factor,
   refreshes authoritative rows, and samples PostgreSQL `clock_timestamp()` after
   all waits. It verifies real RFC 6238 TOTP with the existing ASCII-only verifier
   and consumes the factor's shared greatest accepted counter. Recovery tokens,
   Unicode digits, replayed counters, stale versions and replaced factors cannot
   prove a challenge. Success rotates the secret, persists `proved` evidence and
   returns only `LoginProofIssued`; the original challenge secret stops working.
3. `consume(token, audience, request_id, consumer)` revalidates proved authority
   and invokes an explicitly supplied trusted consumer with frozen `ProvedLogin`
   evidence. Invalid authority raises `PermissionError` before invoking it. The
   command marks consumed before callback invocation to reject recursive reuse,
   writes mandatory audit/outbox, then refreshes and rechecks the deadline and
   original evidence after all effects. It returns the consumer's generic result.
   Consumer errors, mandatory-effect failures and late denials roll back the
   entire nested command, leaving the proof unconsumed even when the caller catches
   the error and commits its outer transaction. Concurrent consumers serialize;
   exactly one can consume a committed proof.

The absolute lifetime is **300 seconds from the initial challenge** through final
consumption. Proving never extends it. Each challenge permits five guesses. All
login challenges share the existing factor's five-failure/five-minute lockout and
replay counter, including the MFA service. An expired factor lockout resets the
factor failure budget when the next guess is recorded; it never resets an
individual challenge's exhausted budget. Valid-challenge wrong guesses return
`None` so callers can commit denial counts. Stale/expired authority and corrupted
encrypted seeds return `None` without changing guess counters. A deadline crossed
after writes raises a denial through the command savepoint to roll those writes
back. Broken encrypted seeds fail closed and require operator investigation; this
primitive does not silently replace factors or repair ciphertext.

The trusted consumer must use the **same session and caller-owned transaction**,
propagate failures, avoid commit/rollback, and defer external effects through the
transactional outbox. Database rollback cannot undo external side effects. It must
not fabricate actors/sessions or infer a default issuer from successful proof.
Outer composition must obtain any **earlier owner locks before calling consume**.
In particular, composition that reads/records legal consent must call
`SqlLegalPolicy.current_documents()` to acquire its publication lock before
identity → challenge → factor; acquiring publication for the first time inside
the callback would invert the existing publication → identity order.

This foundation is deliberately legal- and workspace-neutral. The [returning-login composition](returning-login.md) independently validates current legal consent, activation/completion evidence,
current audience-specific memberships/assignments/grants and scoped workspace
eligibility before explicit session issuance. Its HTTP endpoints, transport budgets
and public error policy are implemented. Refresh rotation, workspace switching and
native returning-login consumers remain later increments. Neither a challenge nor a proved secret resolves through ordinary
bearer-session lookup.

Migration `0012_login_challenges` follows `0011_completion_recovery` and adds only
the explicitly registered/owned `uvse_login_challenge` table. PostgreSQL constraints
bind audience, status/timestamps, positive versions, digest syntax, five-guess
bounds and the fixed 300-second deadline. Identity/factor ownership and current
revision are revalidated in source under row locks. The migration supports the
existing disposable-schema upgrade/downgrade and metadata-drift checks.

`inspect(token=..., audience=...)` reads the current actual proved evidence under
identity → challenge → factor locks, without rotating, consuming or extending its
original deadline. Preview composition locks current legal publication first and
inspects again after discovery/eligibility waits.
