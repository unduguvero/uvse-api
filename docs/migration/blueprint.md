# Independent FastAPI implementation sequence

**Governing decision:** [ADR 001](../architecture/decisions-independent-platform.md). This replaces the former Django shadow-read, compatibility and table-handover migration plan. `undugufcms` is read-only historical source; no Django service/database may be required by the new platform.

## Current increment

Phase 4 implementation now covers full onboarding and its initial authorized
Client/Admin workspace. See [complete onboarding](../architecture/complete-onboarding.md)
for implemented migrations, exact source binding, key-retention limits and explicit
Phase 5/6 boundaries. The following phase entries retain their historical acceptance
limits; they do not negate later implemented capabilities.

Phase 1 establishes an independent backend foundation: removal of Django runtime adapters/probes, Client/Admin audience and separate restricted-purpose contracts, canonical onboarding readiness/summary/confirmation policy, owned PostgreSQL audit/outbox/idempotency schema, migrations and focused architecture/database tests. It does not expose working signup/login/onboarding, deliver email or replace mobile/web transport. Record exact executed verification and remaining gaps in the local implementation progress artifact.

Phase 2 implements organization hierarchy, separate memberships/administrator
assignments, pending one-time platform bootstrap, identity/credential lifecycle,
restricted session storage/revocation and a live selected-authority provider.
These are internal foundations: HTTP providers/business issuers, activation,
invitations, verification, real MFA/PIN and consumer integration remain unavailable.
See [organization/identity architecture](../architecture/organization-identity.md).

The original `_local/docs/audits/uvse-user-journeys-audit.md` remains unchanged. Its KYC restrictions, PIN deferral and quarantine advice are superseded. Historical source maps and pilot/signature/session documents are explicitly reference-only.

## Ordered delivery

| Phase | Modules and acceptance boundary |
| --- | --- |
| 1. Architecture/foundation | independent configuration/database ownership, removal checks, typed canonical policy, audit/outbox/idempotency persistence and real disposable PostgreSQL verification |
| 2. Organization/identity | hierarchy, role/scope assignments, platform bootstrap, independent identities/credentials and session foundations |
| 3. Invitations/consent | atomic invite acceptance, current effective legal snapshots/acceptance, verified email and durable delivery; initial native integration |
| 4. Complete onboarding | profile persistence, optional private KYC/review, verified TOTP/recovery acknowledgement, required PIN, safe summary and exact-version atomic confirmation/activation |
| 5. Login/workspaces | credentials + authenticator TOTP, refresh rotation/reuse protection, live Client membership/Admin assignments, workspace restoration/switching |
| 6. Operations | scoped audit/inbox/delivery operations, KYC review, recovery/security management and concurrency/failure testing |
| 7. Web parity | Client/Admin web journeys using the same backend authority; secure server session/BFF, HttpOnly cookies, origin/CSRF checks |
| 8. End-to-end verification | fresh database provisioning; Member/Admin and returning-login journeys; KYC skipped/pending access; PIN/scope/session enforcement; audit/delivery durability; native/web verification |

## Release evidence

For each increment distinguish implemented/tested, implemented/unverified, planned, disabled and superseded. Unit contract tests do not prove persistent workflows or actual native/web journeys. Use disposable PostgreSQL integration tests for migrations and persistent behavior; never historical databases or production credentials.

Shared endpoint changes require explicit mobile/web contract replacement and appropriate generated-client/OpenAPI updates once operational routes exist. Do not preserve old contracts through an adapter simply to avoid consumer work. Existing UI/screens and design tokens should be reused where appropriate.

Unfinished home/finance/security actions must stay unavailable without Django fallback or fabricated success. KYC remains informational; mandatory gates and final confirmation cannot be bypassed by frontend state. Production legal content and provider secrets require approved publication/configuration rather than invented values.
