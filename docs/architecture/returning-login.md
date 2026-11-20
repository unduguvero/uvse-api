# Returning password/TOTP login

Client and Admin returning login is implemented by the independent FastAPI API.
The ordinary bearer resolver accepts only actual sessions. A password challenge
and its rotated proved secret grant no business access. Native consumers now use
the independent login, refresh, session and workspace-switch contracts.
Password reset and manual authenticator recovery are implemented as separate
flows. Web BFF transport remains a later increment.

| POST path under `/api/v1` | Body | Result |
| --- | --- | --- |
| `/auth/login` | email, password, audience | challenge ID/token, `login_totp`, required factor `totp`, original expiry |
| `/auth/password-reset/start` | email, audience | Generic accepted response and short-lived challenge reference; does not reveal whether an account exists |
| `/auth/password-reset/confirm` | challenge ID, audience, six-digit email code, new password | One-time password update, challenge consumption and session revocation |
| `/auth/login/totp` | audience, challenge_token, six ASCII digits in code | rotated proof_token, `login_selection`, original expiry, preview |
| `/auth/login/contexts` | audience, proof_token, optional UUID cursor and limit (default 50, max 100) | own current context page and readiness preview |
| `/auth/login/complete` | audience, proof_token, context `{kind,id}`, optional exact legal_acceptances | real `AuthenticatedSessionResponse`, sharing `BusinessSessionView`, plus access_token/token_type |
| `GET /auth/workspaces` | bearer + required `audience` query | bounded active contexts owned by this identity in the same audience |
| `POST /auth/workspaces/switch` | bearer + `{audience, context:{kind,id}, code}` | fresh TOTP, exact target recheck, source pair revocation and new scoped session pair in one transaction |

All bodies reject extra fields. Context kind is exactly `membership`,
`admin_assignment` or `platform_grant`; clients cannot supply role, capabilities,
organization or tenant authority. Safe choices include server role, organization
ID/name/kind and capabilities. Proofs belong in redacted bodies, never URLs.
TOTP codes come from the configured authenticator, not email. Error/validation
responses contain safe codes and a server-generated request ID and use no-store.
Password subjects use the credential normalizer. Password, TOTP, discovery and
completion have separate peer-first budgets: subject 10 and peer 100 per 900s.
Expected denial counters/budgets and generic redacted denial audit/outbox commit.

Workspace switching accepts no caller role or capability. The target must be a
currently active membership, Admin assignment or Admin platform grant owned by
the authenticated identity and matching its audience. A valid TOTP is consumed
even when a stale or foreign target is rejected. Success carries only the real
fresh TOTP evidence to a new session, retires the source session and refresh
family, and fences the new pair against current legal and target authority before
return. A lost response requires a fresh login; the command has no retry or
response replay cache.

Preview reports user/audience, actual proof deadline, missing mandatory gates,
allowed actions, current legal content when consent needs renewal, the current
page and explicit next cursor. A preference comes only from the latest persisted
same-user/audience business selection ordered by created time and UUID. That
selection is resolved against current authority; expired/revoked preference never
hides alternatives. A valid preference or a known single eligible choice may be
selected automatically in the preview. Completion always supplies an explicit
reference and re-resolves it. No unscoped business session exists.

Organizations owns the separate public current-context directory. It reads only
the proved user's active assignments/memberships, scans past invalid ancestry,
and locks the exact row and active ancestry for selection. IAM owns platform
grants and checks audience, ownership, lifecycle and actual time after waits.
Consumers use public contracts and never import private Organizations models.

Returning eligibility requires current active/activated identity, verified email,
required profile, the actual verified factor, current acknowledged recovery
bundle, configured PIN, current exact legal consent, and historical completed
setup by user with completed_at no later than the actual clock. Old receipt
security version/audience and original inviter authority are not current login
authority. KYC status, PIN lockout and remaining recovery-code count are not gates.
Fresh proof after a security-version change is required.

The caller owns the transaction. Current legal publication is locked before
identity/challenge/factor or placement locks. Exact current acceptances, proof
consumption, selected authority, session, same-session MFA proof, audit/outbox and
encrypted-recipient `sessions.signed_in` notice share one savepoint/transaction.
The notice is generic static text with no secret payload. Session TTL is exactly
900 seconds from its actual creation clock; only the opaque bearer digest is
persisted. The same-session MFA proof retains the original real login verified_at,
factor revision and security binding. Clock/authority/eligibility fences run after
mandatory effects, including the proof consumer's final consumption audit/outbox.
An outer issuance savepoint also covers that final fence. A caught denial followed by an outer commit cannot retain a
partially consumed proof, consent command or session.

Consumption is one-use and has no replay cache or idempotent bearer replay.
A lost committed response requires fresh password/TOTP. A completion response has
no invented receipt_id or refresh field.

Existing business home/workspace, invitation, organization, KYC and security
requests require renewed current legal acceptance through a request-level gate.
That gate obtains the publication lock before mutation/resource locks, leaving
resource authorization focused on current exact authority. Logout and proved
login discovery/consent remain usable while consent is outdated.

Password reset starts from the email already entered on the login screen. The
client does not ask the user to enter it again after choosing “Forgot password”;
the API keeps a generic start response and requires a six-digit email code
before accepting a new password. Password reset and lost-factor recovery are
different workflows.

Lost-authenticator recovery is offered at the MFA challenge after password
verification. The client carries the email from that login attempt into the
recovery flow, then uses the manual, Admin-reviewed photo-ID process. Recovery
does not issue a business session; the user must enroll a replacement
authenticator and acknowledge its new recovery bundle before returning to
sign-in.
