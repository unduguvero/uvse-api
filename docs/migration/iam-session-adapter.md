> **SUPERSEDED — HISTORICAL REFERENCE ONLY (2026-10-29).** The adapters, probes, tests and configuration described below have been removed from the independent FastAPI runtime. Do not execute these instructions or reintroduce shared keys, legacy tables, gateways or compatibility paths. Use [ADR 001](../architecture/decisions-independent-platform.md) and [the independent implementation sequence](blueprint.md). All implementation/status claims below describe the historical baseline only.

# IAM migration — read-only legacy session verification checkpoint

**Source of truth:** `miannilisso/undugufcms` at commit `f7a75894be4cee5af13aa905bd059ba791878ff3`, particularly `users/authentication.py`, `users/permissions.py`, `users/auth_policy.py`, `users/audiences.py`, `users/token_views.py`, `users/models.py` and `users/test_session_authentication.py`.

**Status: INACTIVE / NOT PRODUCTION AUTHENTICATION.** This branch does **not** register an IAM authenticator in `uvse_api.main` and does not expose migrated login, token refresh, Support, Admin or Client endpoints.

## Implemented

- `domains/iam/authentication/legacy_routes.py`: exact historical Django audience routing, including the special restricted MFA-setup and account-deletion paths.
- `domains/iam/authentication/legacy_policy.py`: pure session-bound policy for exact user ID and current access JTI, session and JWT expiry, audience, suspicious and active state, active user, profile presence, MFA setup, deletion restrictions and separately verified current audience eligibility.
- `domains/iam/authentication/session_reader.py`: a SELECT-only SQLAlchemy Core query against Django-owned `users_usersession`, `users_customuser` and `users_profile`. Missing and duplicate exact-session bindings fail closed. No ORM metadata or Alembic ownership is claimed.
- `domains/iam/authentication/legacy_request.py`: a FastAPI Request wrapper for **legacy paths only**, with Bearer parsing, trusted audience map and generic denial.
- Negative tests use injected **fake** token decoders and eligibility providers. Test doubles are not cryptographic verifiers and are not installed in the main app.

`LegacyDjangoAuthenticator` takes explicit `AccessTokenDecoder`, `SessionReader` and `EligibilityVerifier` dependencies. The built-in default eligibility verifier is **deny all**.

## Requirements before enabling a real verifier

1. Implement a signature-verifying **access-token-only** decoder using Django's exact current SimpleJWT key algorithm and signing/verifying configuration. Reject refresh, onboarding and unbound tokens. Use securely managed keys; do not copy Django's production SECRET_KEY into source or browser apps.
2. Reproduce Django's **current** `is_session_eligible_for_audience` semantics from an authoritative live source: membership must be active and match current profile CBO; Admin needs current staff assignments or active platform grant, bound to session grant ID; Web and restricted Onboarding need their specific invitation/profile lifecycle rules. A global user role is insufficient.
3. Retain Django's `UserSession.last_activity`, expiry/termination side effects, and refresh-token JTI rotation/blacklisting while Django owns sessions. A SELECT-only shadow adapter cannot emulate those writes; do not route live traffic to it until lifecycle ownership is designed.
4. Confirm Django JWTAuth requires completed MFA for Client/Admin except the dedicated security setup adapters. The account-deletion exception bypasses only eligibility in a deletion-requested state; it does **not** bypass session validity or MFA setup.
5. Provide parity tests against anonymized restored PostgreSQL data and actual signed/invalid/expired token fixtures; verify simultaneous revocation, ambiguous sessions, grants, changing CBO membership and different audiences.
6. Plan a cutover for one IAM operation with rollback and a single authoritative session writer. Do not enable login, token refresh, or user-facing business endpoints from these initial contracts.

## Isolated testing

```bash
uv run ruff check .
uv run ruff format --check .
uv run mypy src/
uv run python scripts/check_architecture.py
uv run pytest -q tests/test_legacy_auth_policy.py tests/test_legacy_routes.py
uv run pytest -q tests/test_legacy_session_reader.py tests/test_legacy_request_adapter.py
```

These tests use static policy fixtures and in-memory SQLite. No Django production database is required. For real PostgreSQL, use a **dedicated read-only role** with SELECT on `users_usersession`, `users_customuser` and `users_profile` on a restored anonymized copy, not the main Django application role. Eligibility verification will require additional tables and authoritative provider design, with separately reviewed grants.

No additional integration should be declared production-ready while GitHub Actions reports `startup_failure` before jobs run.
