# Admin Assignment Role Change Implementation Plan

> **For agentic workers:** Implement in the current session with the API and mobile checks below. Keep each repository change focused and independently verifiable.

**Goal:** Let an authorized Admin change another active staff assignment's role and organization in one revision-checked action.

**Architecture:** Keep the existing assignment ID so business sessions resolve the updated role and organization on their next request. The API requires both source-role revocation and destination-role grant authority, applies the organization-kind role mapping, and records the transition transactionally. Mobile exposes the operation from the scoped Staff list in a BottomSheet.

**Tech Stack:** FastAPI, SQLAlchemy 2.x, PostgreSQL, Pydantic v2, generated OpenAPI TypeScript contracts, Expo/React Native, NativeKit.

**Spec:** UVSE Implementation Goal, Priority 2 — Community and Organization Management, in the user-provided pasted prompt.

## Global Constraints

- Preserve organization tenant boundaries and the existing one-to-one role/organization-kind mapping.
- Deny self changes, inactive or expired assignments, stale revisions, and targets outside actor grant/revoke authority.
- Keep audit/outbox effects inside the caller-owned transaction; do not change the reusable E2E database.
- Use a NativeKit BottomSheet and versioned public mobile API contracts.

## Review Focus

- An actor who can revoke the source role but cannot grant the destination role is denied; the reverse is also denied.
- A destination role inconsistent with its organization kind is rejected without changing the assignment.
- Duplicate current assignments and stale revisions cannot produce partial changes.
- Self role changes and inactive, pending, expired assignments remain denied.
- Audit history includes both old and new organization/role values, without exposing private profile data.

---

### Task 1: API role-change command

**Files:** `src/uvse_api/domains/organizations/service.py`, `tests/test_organization_admin_http.py`, `tests/test_organizations.py`.

- [x] Add failing HTTP tests for a scoped Foundation Admin's Group Leader → CBO Admin move, replay, stale revision, self-change, role/scope mismatch, duplicate assignment, and insufficient grant/revoke authority.
- [x] Run the focused tests and confirm the new route/command is absent.
- [x] Implement `change_assignment_role(session, actor, authorizer, request_id, assignment_id, expected_version, organization_id, role)` with a row lock, source/destination authorization, active-state and expiry checks, uniqueness protection, version increment, and transactionally recorded old/new values.
- [x] Run focused PostgreSQL tests; the route test confirms assignment, audit, outbox-backed inbox notice and idempotent replay share the successful command.

### Task 2: API contract and generated mobile types

**Files:** `src/uvse_api/api/journeys/community.py`, audit/notification contract files, generated OpenAPI files in `uvse-mobile`.

- [x] Add `StaffRoleChangeRequest` and `POST /admin/community/staff/{assignment_id}/role-change` with the shared idempotency boundary.
- [x] Verify live OpenAPI output, regenerate the mobile contract, and run the contract drift check.

### Task 3: Mobile Staff workflow

**Files:** `uvse-mobile/packages/api/src/community.ts`, `packages/mobile-runtime/src/community-screen.tsx`, `packages/mobile-runtime/test/business-navigation.tsx`.

- [x] Add a validated role-change API method and a role/scope selector sheet visible only when the current Admin role can manage that assignment class.
- [x] Add API and Admin navigation coverage for destination selection, successful change, and revision/idempotency payload. The backend tests cover denied and no-op states.
- [x] Run mobile runtime/workspace tests (506 passing), lint, typecheck, generated contract checks, and Client/Admin builds.

### Task 4: Evidence and integration

- [x] Update the Community implementation status with verified API/mobile behavior and remaining transfer-policy dependency in the readiness audit and architecture record.
- [x] Update the Undugu Vero code-review graph after API source changes; inspect the affected flows/test context and source directly.
- [x] Run required API checks against the guarded disposable PostgreSQL database; never run pytest against the reusable E2E database. The warning-strict full suite passed 984 tests with zero skips, and all static checks passed.
- [x] Finish non-mutating Android QA. A one-ABI x86_64 Admin debug APK was built and installed; the Foundation Admin fixture opened the Staff list, selected a destination in the role/workspace BottomSheet, and cancelled without submitting. No Samsung is currently connected.
- [x] Commit and push API (`36946de`) and mobile (`5ea6b90`) separately; verified each repository has only the `main` worktree and branch, and local `main` matches the sole remote `origin/main`.
