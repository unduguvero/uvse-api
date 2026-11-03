# Internal refresh engine — Phase5C1

This increment supplies FastAPI-owned persistence and trusted domain commands.
It does **not** expose a refresh endpoint, issue refresh credentials from public
login/activation routes, or add mobile refresh support. Existing HTTP credentials
remain finite access-only sessions. Integration belongs to the following increment.

## Ownership and evidence

`iam/sessions/refresh_models.py` owns `uvse_refresh_family` and
`uvse_refresh_token`; explicit revision0013 and the ownership manifest register
both. Existing sessions migrate with credential generation1 and their original
access digest/deadline. No authentication family is backfilled. Populated lineage
blocks downgrade so replay evidence cannot silently disappear.

The online downgrade requires `READ COMMITTED` and takes an `ACCESS EXCLUSIVE`
family-table lock before checking for retained lineage. It waits for concurrent
attachment to commit, then refuses if any family exists. Snapshot isolation is
rejected rather than resetting isolation or committing the caller's transaction:
Alembic has already read its revision, and a later lock cannot refresh that
snapshot. See the [PostgreSQL 16 lock documentation](https://www.postgresql.org/docs/16/sql-lock.html).

A family binds one actual business session, identity, audience, security version,
current factor ID/revision and original TOTP authentication timestamp. Composite
FKs enforce session ownership/purpose and factor ownership. Factor revision is an
immutable historical snapshot, deliberately not an FK to the mutable current
revision. A database trigger prevents changes to the original authentication
binding and absolute deadline. Display metadata is bounded, self-declared and
never authorization or verified device identity.

`RefreshService.attach` is a trusted issuer operation, not a bearer exchange.
It requires actual persisted same-session TOTP evidence, current readiness and
selected authority, and recent original proof/session creation. Restricted,
foreign, stale, recovery-only or mismatched evidence cannot acquire a family.
Initial activation currently has no business-session MFA evidence; this engine
cannot manufacture it. Later issuance integration must copy the actual validated
source proof timestamp through the authorized activation/recovery transition.

## Rotation and replay

Refresh credentials are `uvr1_` plus32 random URL-safe bytes (48characters).
Only SHA256 digests are persisted. One family has one current token; consumed
rows retain same-family parent/generation lineage and at most one successor.
Results carry secrets in repr-excluded SecretStr fields and return each new pair
once. There is no raw credential cache, idempotency bearer replay or deterministic
reconstruction. Consumed lineage is retained; pruning is not implemented.

Rotation preserves logical session ID and exact selected authority. It rotates
both opaque credentials, increments access credential generation and updates the
rolling idle deadline. Trusted actors carry that generation; unchanged clipped
expiry cannot make a stale actor valid. The access resolver rechecks the presented
digest after its session-ID hint lookup so an old bearer cannot obtain a newly
rotated actor. It rereads family revocation/ownership/generation/deadlines even
with a retained ORM identity map. Legacy access-only sessions keep finite semantics.

Server policy: access15minutes; Admin absolute12hours/idle30minutes; Client
absolute30days/idle7days. These are new internal defaults, not a claim of exposed
refresh behavior. Only successful rotation advances idle; absolute expiry never
moves. Expired access may refresh while its own current family/token remains
valid. Revoked sessions cannot refresh. Rotation never refreshes MFA proof time,
changes scope, consumes a TOTP counter, or extends lifetime through ordinary traffic.

A same-audience consumed credential for a still-live matching family is replay.
It revokes that family and logical session only, with mandatory audit/outbox and
a static encrypted-recipient notice. The internal `RefreshDenied` result returns
normally so the caller can commit those denial effects; raising inside an HTTP
command savepoint would roll them back. Future transport must keep this distinction
while returning generic redacted errors. Unknown/wrong-audience/malformed tokens
cannot revoke a target family. Two concurrent rotations produce at most one pair;
the second detects reuse and can invalidate the first result immediately. Native
single-flight coordination is therefore required before exposing mobile refresh.

## Transactions and current authority

Publication lock precedes identity, session, family, token/factor and exact scope
locks. Hint lookups confer no authority. Commands use caller-owned savepoints and
never commit. Real clock_timestamp samples follow waits and mandatory effects.
The final fence refreshes already-locked ORM rows, rechecks current factor,
acknowledged bundle, profile, PIN, historical completion, legal consent and exact
own live context/active ancestry. Historical receipt security version/audience,
original inviter/placement, KYC state, PIN lockout and recovery-code count are not
perpetual login authority/gates. Attachment/rotation failure retains no partial
consumption, session mutation or expiry extension even if the caller catches a
denial and commits. Mandatory replay-notice failure likewise rolls back revocation.

Logout/self-security integration remains separate; existing session revocation
already blocks its family because rotation checks the actual session. Public
issuance, explicit family revocation transport, logout-all, device listing,
refresh budgets, response contracts, and native secure-pair/single-flight storage
remain following work. Web credentials later belong behind an HttpOnly/cookie/BFF
boundary with origin/CSRF protection, never in browser JavaScript.

## Verification scope

Focused tests use actual returning password/TOTP evidence and disposable owned
PostgreSQL schemas. Coverage includes serial/concurrent rotation and replay,
credential-generation/digest races, current authority/security/legal mutations,
mandatory-effect rollback and raw-SQL stale-ORM changes, real identity/session/
family/token/factor/profile/membership/publication lock waits crossing idle expiry,
real outbox delay crossing context expiry, metadata drift, populated0012 upgrade,
FK/lineage constraints and guarded downgrade. Full command results/counts are
recorded in the local Phase5 refresh progress report after final verification;
this document alone does not assert a passing suite or public refresh support.
