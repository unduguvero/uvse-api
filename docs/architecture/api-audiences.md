# Product audiences and restricted session purpose

**Phase 2 status:** typed contracts, deny-by-default dependencies, persisted restricted session primitives and a database-backed selected-authority policy. No HTTP IAM provider or user-facing onboarding/login business routes are installed. [ADR 001](decisions-independent-platform.md) replaces earlier Django audience policy. See [organization and identity foundations](organization-identity.md).

| Application | Product audience | Platform |
| --- | --- | --- |
| Client Mobile | `client` | Expo / React Native |
| Admin Mobile | `admin` | Expo / React Native |
| Client Web | `client` | Next.js |
| Admin Web | `admin` | Next.js |

`domains/iam/contracts.py` defines exactly these two `Audience` values. Web is a delivery platform. `SessionPurpose.BUSINESS` and `SessionPurpose.ONBOARDING` are distinct from audience; an onboarding-purpose Client/Admin session must not pass business-route dependencies merely because its audience matches. A future continuation route must explicitly declare and enforce its restricted purpose and action limits.

`AuthenticatedActor` contains a trusted user UUID, session UUID, audience, purpose and timezone-aware expiry. Only a configured server authenticator may construct it after validating independently issued credentials/tokens and live session/account state. Its constructor and these dependencies do not implement a token verifier or prove active membership, grants or MFA.

`ResourceScope` holds server-resolved resource, organization and tenant identifiers. `AuthorizationBackend` evaluates a concrete action and actual scope against current grants, assignments, lifecycle and required step-up. Platform grants are separate from organizational membership. A valid business audience does not itself authorize a resource.

`api/dependencies/actor.py` returns 503 without an authentication provider and 401 for absent/expired identity. `audience.py` returns 403 for an audience mismatch or restricted onboarding purpose on a business route. Permission checks require the independent authorization backend and explicit scope; missing providers fail closed. Test fakes are never installed by the application factory.

Do not trust `X-Role`, `X-Audience`, app names, client-supplied workspace IDs or frontend routes. Admin scope must be revalidated for each action; a selected workspace is a preference, not a grant. No KYC state is a permission input. Returning sessions require current mandatory security/readiness checks and live assignment eligibility.

The internal Phase 2 provider resolves selected assignment, membership or platform grant from the persisted session and rechecks identity security version, lifecycle, expiry, actor binding, live hierarchy and permission. Restricted onboarding proofs are random opaque secrets; only SHA-256 digests are stored. There is no production business-session issuer or fabricated MFA evidence. The application factory does not install these internal providers before the real journey/transport policies exist.

The old Web/Onboarding audience values are intentionally removed. Existing Django-derived mobile/web consumers require replacement contracts; no compatibility decoder, proxy, shared signing key or legacy audience fallback is permitted. Complete production session lifecycle, refresh rotation/reuse detection, TOTP login, secure web BFF cookies/CSRF and route-level policies remain later-phase work.
