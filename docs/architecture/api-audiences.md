# Explicit security contracts — design and initial code

**Status:** Only typed contracts and deny-by-default dependencies are implemented. No production IAM provider is installed, and no user-facing business routes have been enabled.

The authoritative Django policy is still `users/authentication.py`, `users/audiences.py`, `users/auth_policy.py`, `users/permissions.py` in `undugufcms`.

## Trusted boundaries

`domains/iam/contracts.py` exposes:

- `Audience`: `client`, `admin`, `web`, `onboarding`.
- `AuthenticatedActor`: trusted user UUID, active session UUID, fixed audience, timezone-aware expiry.
- `api/dependencies/actor.py:AuthenticationBackend`: transport-side implementation protocol, **not** JWT parsing logic. A future implementation must verify signature, algorithm/key rotation, active session/JTI, account state, audience eligibility, MFA/device challenges, token revocation and session expiry.
- `ResourceScope`: trusted resource/organization/tenant identifiers resolved from persistence, not request headers.
- `AuthorizationBackend`: server-side action/resource policy decision against current grants and assignments.

`api/dependencies/actor.py` returns HTTP **503** without an installed authentication provider, **401** for invalid/expired actor. `api/dependencies/audience.py` returns **403** if a validated actor is used against a mismatched route-declared audience. `api/dependencies/authorize.py` requires a live authorization provider and returns **403** for denied resource operations.

A successful audience check **does not authorize a financial or administrative resource**. Explicit scope checks are required after obtaining an authoritative resource. The fake backends in tests are **test-only** and must never be installed in the app factory.

## Application audiences

- **Client**: active approved eligible Member CBO persona (including staff with a distinct member persona). No staff workspace by default.
- **Admin**: current organizational leadership assignment or independently audited platform grant; selected workspace must be revalidated for every action.
- **Web**: separate legacy Web audience during migration. Do not accept Client/Admin credentials on Web-only legacy API routes.
- **Onboarding**: restricted continuation for invite/verification and approval steps; no wallet or dashboard access merely because an invitation was claimed.

The server's own route group determines expected audience. Ignore user-supplied `X-Role`, `X-Tenant`, `X-Audience` or app-name headers as evidence of authority. Existing Django route paths must remain under gateway ownership until parity tests and the planned reauthentication policy have been reviewed.

Do not enable a new login endpoint or claim production authentication is implemented as a result of these contracts. Token renewal, session revocation, policy/tenancy enforcement, mobile/web flows, public error contracts and real authorization tests remain migration gates.
