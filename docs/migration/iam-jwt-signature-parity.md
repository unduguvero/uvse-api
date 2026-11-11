> **SUPERSEDED — HISTORICAL REFERENCE ONLY (2026-10-29).** The adapters, probes, tests and configuration described below have been removed from the independent FastAPI runtime. Do not execute these instructions or reintroduce shared keys, legacy tables, gateways or compatibility paths. Use [ADR 001](../architecture/decisions-independent-platform.md) and [the independent implementation sequence](blueprint.md). All implementation/status claims below describe the historical baseline only.

# IAM signing compatibility — opt-in HS256 decoder

**Implementation:** `src/uvse_api/domains/iam/authentication/jwt_decoder.py`.

This component validates Django SimpleJWT-style **access** JWTs with a pinned HS256 algorithm. It requires a verification key to be passed explicitly. `uvse_api.main` does not instantiate it or make any business endpoints accessible.

## Derived from the Django codebase

In `undugufcms/core/settings.py`, `SIMPLE_JWT` specifies access/refresh lifetime, token rotation and blacklisting, but does not override its default HS256 algorithm. `users/authentication.py` further requires exact user/JTI matching with an active session and correct audience. `users/permissions.py` requires an existing Profile and completed MFA for Client/Admin routes apart from dedicated MFA setup routes.

An independently verified signature does **not** replace the Django `UserSession` and current eligibility checks.

## Synthetic test scenarios

`tests/test_legacy_jwt_decoder.py` covers valid access tokens, incorrect key, expired token, refresh token rejection, unknown audience, missing claims, malformed user UUID, invalid JTI, unsigned token, tampered payload and insufficient key length.

The tests use **throwaway test keys**, not application credentials. Independently reproducing the decoder and test fixture in a local Python environment passed 17 focused cases on 2026-10-28. This is **not** a complete `uvse-api` suite run.

## Remaining security and cutover requirements

1. Confirm current Django SimpleJWT signing configuration, verify key source and key rotation policy at deployment time. Never commit a key or export it to client applications.
2. Implement and integration-test read-only current audience eligibility (approved CBO membership, active staff leadership assignments, platform-grant event binding and onboarding rules) using authoritative Django state.
3. Verify revoked, rotated, suspicious, expired and ambiguous sessions against an anonymized Django PostgreSQL copy, including concurrent state changes.
4. Define ownership of session activity writes, token refresh and token blacklisting during coexistence.
5. Require an explicit rollout gate before registering any authenticated user-facing route. Do not enable the decoder or read-only session adapter simply because synthetic signature tests pass.
