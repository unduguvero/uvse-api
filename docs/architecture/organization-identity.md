# Organization and identity foundations

Phase 2 implements internal persistence/services; the public HTTP surface and
Client/Admin consumers remain unchanged. [ADR 001](decisions-independent-platform.md)
and the accepted user-journeys specification govern later activation.

## Authority and hierarchy

`organizations/models.py` stores Foundation → Branch → CBO → optional Group in
one typed table. Composite FKs and CHECKs enforce exact parent kinds, preventing
cycles. Reparenting is not an application operation. No singleton Foundation or
one-CBO-per-person rule is invented. Member membership requires a CBO and optional
Group belonging to that CBO; it is separate from administrator assignment.

Public `organizations/contracts.py` owns scope/snapshot types, permissions and the
authority protocol. IAM consumes it through `SqlOrganizationAuthority` injected
by trusted composition; it does not read Organizations private models. Audit has
a public transactional append command in `audit/contracts.py`.

| Selected current authority | Ordinary delegation permitted within its scope |
| --- | --- |
| Separate platform grant | All administrator roles and Member membership |
| Foundation Administrator | Foundation/Branch/CBO Administrator, Group Leader, Member |
| Branch Administrator | CBO Administrator, Group Leader, Member |
| CBO Administrator | Group Leader, Member |
| Group Leader | Member in the selected Group |
| Member | None |

The v1 matrix preserves the inspected delegation baseline, including Foundation
peer delegation; Branch/CBO peers are excluded. Platform authority is never an
ordinary assignment or invitation role. Permission names and exact sets live in
the public contract. Declaring a future audit/KYC/invitation permission does not
implement its route.

Provisioning creates pending assignments/memberships only. A live Admin business
actor, explicit target permission and actual resolved scope are required. All
ancestors must be active; multiple legitimate assignments may coexist. Selected
session binding narrows authority to one assignment or platform grant. Client
membership never confers administrative access, and staff assignment never
creates Client membership. Client self/home access binds the actual membership
ID; organization reads cover only its CBO/optional Group.

Pending provision commands reauthorize after INSERT resolves target-identity FK
or uniqueness waits. Insertion and effects are enclosed in a savepoint, so a late
expiry/revocation/version denial cannot leave a row behind even if a caller catches
the exception and commits unrelated outer work.

### Admin assignment role and workspace changes

`POST /api/v1/admin/community/staff/{assignment_id}/role-change` changes an
existing active assignment in place. The request carries `expected_version`, a
destination `organization_id`, and the role required by that organization's
kind. The assignment ID remains stable, so the assigned Admin's existing
business sessions resolve the new role and scope on their next request. A
Client membership is unaffected.

The caller must hold both `assignments.revoke.<source-role>` in the source scope
and `assignments.grant.<destination-role>` in the destination scope. Self
changes, pending/revoked/expired assignments, stale versions, no-op changes,
role/kind mismatches, and duplicate active assignments fail without partial
effects. A successful update increments the assignment version and writes a
source-scope audit record with the old and new role/scope, a transactional
outbox event, and an Admin inbox notice linked to that audit record. The
idempotency key binds the assignment, destination, role, and expected version.

## Identity and credentials

Identities have independent UUIDs, canonical unique email, lifecycle and increasing
security version. Syntax validation uses email-validator without external DNS;
email proof remains a separate Phase 3 gate. Login identifiers deliberately use
case-insensitive ASCII local parts and normalized ASCII domains. Duplicate creation
is serialized per canonical identifier and protected by database uniqueness.

Passwords use salted Argon2id through argon2-cffi: 64 MiB, three iterations and one
lane. Input is 15–128 characters for new passwords, bounded and valid UTF-8.
Malformed hashes and password inputs fail closed. Provisioning never replaces an
existing credential and increments security version. Verification is an internal
primitive; it does not issue a session or replace login throttling/audit/TOTP.
Operator-only restriction increments security version and invalidates older
sessions. Reactivation, credential replacement/recovery and enforcement HTTP
workflows require their later proved workflows; there is no active-state shortcut.

These parameters exceed OWASP's stated [Argon2id minimum](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html).
The implementation uses the supported [argon2-cffi API](https://argon2-cffi.readthedocs.io/en/stable/api.html)
and [email-validator normalization](https://github.com/JoshData/python-email-validator).

## Sessions and bootstrap

Restricted onboarding issuance returns a random 256-bit opaque proof once, wrapped
in `SecretStr` and omitted from result repr. Only its SHA-256 digest is persisted;
SHA-256 is for random bearer proofs, never password hashing. Each session binds
identity/security version, audience, purpose, lifetime and optional selected
authority. Composite FKs prevent binding another user's assignment/membership/grant.

Resolution and authorization refresh database state even in retained ORM sessions.
Wrong actor/audience/purpose, revoked/expired session, changed security version,
suspended/closed identity, inactive ancestors, stale binding, unknown permission,
tenant mismatch and sibling scope deny access. Locking session commands sample the
database wall clock after waits. Test fixtures seed business rows only to exercise
future consumption; no business-session issuer or synthetic MFA proof is provided.

A restricted source may revoke only its own exact session. Revoking another owned
session requires a live business source with matching audience; cross-audience
session administration requires a later explicit policy and is currently denied.

Bootstrap creates a pending identity, password hash, pending separate platform
grant and permanent one-time marker in one audited transaction. It sets no email,
legal, profile, TOTP, recovery, PIN or activation evidence and returns no token.
See [the operator runbook](../operations/first-admin-bootstrap.md).

## Verified versus unavailable

Real disposable PostgreSQL tests cover hierarchy/role/session constraints,
concurrent duplicate identities/bootstrap, immutable reservation, credential/session
redaction, revocation/expiry/cache behavior, selected scope and atomic rollback.
Migration tests cover fresh head, metadata drift, disposable downgrade/upgrade
and preservation of seeded foundation data.

No public business endpoint, HTTP IAM provider, registration/invitation/consent,
email dispatcher, MFA/PIN enrollment, activation, credentials-plus-TOTP login,
refresh/reuse handling, workspace switching or native/web contract integration is
claimed. Those follow in Phases 3–7. KYC remains informational, with no new gate.
