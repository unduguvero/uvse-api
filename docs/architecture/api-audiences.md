# Product audiences and restricted session purpose

**Phase 4 status:** real Client/Admin signup, profile/private optional KYC,
authenticator/recovery/PIN and exact confirmation now issue an initial scoped business
session. Phase 5 adds returning password/TOTP login and exact current workspace
selection; refresh and switching remain deferred. See
[complete onboarding](complete-onboarding.md).

| Application | Product audience | Platform |
| --- | --- | --- |
| Client Mobile | `client` | Expo / React Native |
| Admin Mobile | `admin` | Expo / React Native |
| Client Web | `client` | Next.js |
| Admin Web | `admin` | Next.js |

`domains/iam/contracts.py` defines exactly these two `Audience` values. Web is a delivery platform. `SessionPurpose.BUSINESS`, `SessionPurpose.ONBOARDING` and the short-lived
`SessionPurpose.ACTIVATION_RECOVERY` are distinct from audience; an onboarding-purpose Client/Admin session must not pass business-route dependencies merely because its audience matches. Continuation routes explicitly enforce their restricted purpose, current pending subject and same audience.

`AuthenticatedActor` contains a trusted user UUID, session UUID, audience, purpose and timezone-aware expiry. Only a configured server authenticator may construct it after validating independently issued credentials/tokens and live session/account state. Its constructor and these dependencies do not implement a token verifier or prove active membership, grants or MFA.

`ResourceScope` holds server-resolved resource, organization and tenant identifiers. `AuthorizationBackend` evaluates a concrete action and actual scope against current grants, assignments, lifecycle and required step-up. Platform grants are separate from organizational membership. A valid business audience does not itself authorize a resource.

`api/dependencies/actor.py` returns 503 without an authentication provider and 401 for absent/expired identity. `audience.py` returns 403 for an audience mismatch or restricted onboarding purpose on a business route. Permission checks require the independent authorization backend and explicit scope; missing providers fail closed. Test fakes are never installed by the application factory.

Do not trust `X-Role`, `X-Audience`, app names, client-supplied workspace IDs or frontend routes. Admin scope must be revalidated for each action; a selected workspace is a preference, not a grant. No KYC state is a permission input. Returning sessions require current mandatory security/readiness checks and live assignment eligibility.

The internal Phase 2 provider resolves selected assignment, membership or platform grant from the persisted session and rechecks identity security version, lifecycle, expiry, actor binding, live hierarchy and permission. Restricted onboarding proofs are random opaque secrets; only SHA-256 digests are stored. The initial issuer requires immutable completion and actual session-bound MFA evidence;
it cannot issue a business session from credentials alone. The Phase 3 journey application composes these persisted providers per transaction; generic future business-route dependencies still fail closed without their own installation.

The old Web/Onboarding audience values are intentionally removed. Mobile uses the replacement contract in Phase 3; the existing web consumer still requires migration; no compatibility decoder, proxy, shared signing key or legacy audience fallback is permitted. Returning password/TOTP login is described in [returning login](returning-login.md). Refresh rotation/reuse detection, secure web BFF cookies/CSRF and the remaining session lifecycle remain later-phase work.
