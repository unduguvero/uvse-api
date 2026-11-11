# Business refresh transport

Activation, returning password/TOTP/context selection and bounded completion
recovery issue an actual access/refresh pair atomically. `refresh_token`,
`refresh_expires_at`, `refresh_absolute_expires_at` and `family_id` are required
alongside the actual access token and current scoped business view. Activation
and completion replacement retain their real `receipt_id`; returning login and
refresh have no receipt. Restricted continuation/recovery credentials remain
access-only. `GET /api/v1/auth/session` returns no credential secret.

`POST /api/v1/auth/refresh` accepts only `{audience, refresh_token}`. The opaque
refresh value has the exact 48-character `uvr1_` format and is never an access
bearer. Socket-peer budgets run first (100 requests / 900 seconds), then a keyed
credential-subject budget (10 / 900 seconds), outside the command savepoint.
Errors are generic, redacted and non-cacheable. Invalid current credentials,
current legal/eligibility denial and replay return `refresh_denied` (403).

Refresh rotates both secrets in the same logical session, preserving the fixed
selected context, original TOTP authentication time and absolute family expiry.
It works after access expiry while the actual refresh and current security,
legal and authority evidence remain valid. A consumed credential's reuse commits
family/session revocation and mandatory audit, outbox and static notice effects
before returning the generic 403. Concurrent use permits at most one returned
pair, followed by family revocation from the losing replay. There is no grace
response cache, raw-secret recovery or idempotent credential replay.

Issuers copy actual persisted TOTP evidence with its unchanged verification time.
Initial activation bridges the validated original onboarding security version to
its exact next activation version. Mandatory effect failures and late evidence
or deadline changes roll back the pair, proof consumption, mapping and activation
as one caller-owned command. Completion recovery follows immutable issuance
edges and revokes all mapped old logical sessions and their families, including
sessions rotated repeatedly since activation. Ordinary refresh adds no replacement
edge. Self logout revokes the family atomically and remains legal/scope-independent
for a current actual access bearer.

The existing audience lifetimes and migration `0013_refresh_families` are
unchanged. This increment does not add session listings, other-device management
or logout-all. Existing native clients may ignore the additive response fields
and remain access-only until their separate refresh/storage/single-flight work
ships. No Django auth, table reader or endpoint participates.
