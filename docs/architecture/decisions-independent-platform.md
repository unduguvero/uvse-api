# ADR 001: Independent FastAPI authority and onboarding policy

**Accepted:** 2026-10-29. **Scope:** governing policy for the new UVSE platform.

The approved complete user journeys specification overrides the historical user-journey audit and earlier migration blueprints. The audit at `_local/docs/audits/uvse-user-journeys-audit.md` is an unchanged historical evidence baseline, not the current product policy.

## Decisions

1. `uvse-api` is the sole runtime business authority for the new platform. It uses its own PostgreSQL database, identifiers, signing keys, credentials, sessions and Alembic migrations. `undugufcms` remains read-only source reference. Do not execute or connect to historical Django services or databases.
2. Remove Django token/session adapters, legacy table readers, support probes, compatibility routes, gateway fallbacks and obsolete integration tests from new application runtimes. Disabling or quarantining these components does not satisfy this decision. Historical documentation may remain only with an explicit superseded notice.
3. The only product audiences are `client` and `admin`, shared by mobile and web. Restricted onboarding is a session purpose, not an additional product audience. Audience alone never grants resource permission; current assignments, resource scope, lifecycle and relevant step-up requirements remain authoritative.
4. KYC is optional and informational in this release. Not submitted, skipped, submitted, pending verification, verified, needs changes and rejected all permit otherwise authorized onboarding completion, activation, assignment activation, home access and resource access. KYC decisions must not automatically suspend or restrict an account. Future restrictions require a separate explicit versioned policy decision.
5. Mandatory onboarding evidence is verified email, both current effective legal documents accepted, complete required profile, verified TOTP, recovery-code acknowledgement, configured Wallet PIN and explicit final summary confirmation bound to the exact current state version. IAM owns Wallet PIN as a standalone required security capability (`iam.wallet_pin`) with one authoritative writer. It must not depend on deferred Finance wallets or transactions; later financial operations consume its public contract.
6. A legitimately invited Member needs no unrelated second manual approval after these gates. Preserve separately defined organizational lifecycle rules without inventing a new generic approval or KYC gate. Administrative authority still requires a live independently authorized assignment or platform grant.
7. Final confirmation must eventually persist confirmation, completion/activation, audit and relevant outbox records atomically and support idempotent retries. A stale or future state version must be rejected. Profile, legal, security or summary-visible changes require revalidation of the version being confirmed.
8. Final summary data uses explicit display fields. Passwords, PIN values/hashes, TOTP secrets/codes, recovery codes, invitation proofs and access/refresh tokens never belong in summary, audit or notification payloads. Private KYC files require scoped access and must not receive public URLs.

## Superseded recommendations

The audit's former KYC restrictions, Wallet-PIN deferral and Django quarantine recommendations are expressly superseded by decisions 2, 4 and 5. Earlier instructions for Django table handover, signature parity, shared sessions, shadow reads or gateway rollout are historical and must not be used as active implementation requirements.

This is an intentional contract break from historical Django-derived consumers. Do not retain a runtime compatibility bridge. Replace the mobile and web transport/session contracts deliberately and test each real FastAPI journey before claiming parity.

## Implementation boundary

Phase 1 provides typed policy contracts, fail-closed dependencies, independent schema foundations, and architecture checks. The canonical contracts calculate readiness and validate confirmation requests; they do not verify email/TOTP, hash PINs, publish legal documents, activate assignments, persist onboarding or expose business routes.

Audit/outbox/idempotency foundations are separate from complete delivery. The outbox now implements transactional enqueue, bounded leases, concurrent claiming, lease-token acknowledgement, retry/backoff and dead-letter primitives. An actual provider dispatcher, delivery receipts/callbacks, inbox/audit APIs, IAM persistence, organization assignments and all operational onboarding/login journeys still require later implementation and real PostgreSQL/consumer verification. Acknowledgement records handler/provider acceptance, never proof of final delivery. The existing mobile/web legacy transport is not replaced by adding these backend contracts.

See [canonical onboarding contract](onboarding-contract.md), [domain ownership](domains.md), [schema ownership](../migration/schema-ownership.md) and [execution sequence](../migration/blueprint.md).
