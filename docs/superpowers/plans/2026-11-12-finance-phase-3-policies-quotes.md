# Finance Phase 3 Policies and Quotes Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add FastAPI-owned, versioned Finance pricing/approval policies, short-lived immutable quotes, and mutually confirmed verified-person links needed for separation of duties.

**Architecture:** Extend the Finance domain with pure KES fee/approval calculation, immutable published policy versions, quote snapshots, and audience-scoped quote APIs. Extend IAM with a separate, mutually confirmed identity-to-person link whose acceptance requires a live session and recent TOTP proof from each identity. Policy and link mutations write audit evidence in the caller's transaction; quotes do not reserve funds or execute money movement.

**Tech Stack:** Python 3.13, FastAPI, Pydantic v2, SQLAlchemy 2.x, Alembic, PostgreSQL, Expo/React Native TypeScript, generated FastAPI OpenAPI contracts, existing audit/MFA/session/organization authorities.

**Spec:** `docs/architecture/finance-audit-notifications-adr.md`; `docs/architecture/finance-implementation-traceability.md`; `_local/docs/UVSE_Finance_Audit_Notifications_Implementation_Master_Prompt_2026-11-12.md` sections 1–2, 4.4, 8.1, 11 Phase 3, and 12.

## Execution Status — 2026-11-12

- Implemented: KES fee/approval policy models and migration, policy math, immutable quotes and validation, platform-grant policy history/draft/publish APIs, idempotency, IAM verified-person links, in-app link notices, mobile quote/link transports, linked-account Settings UI, and platform-grant-gated Admin Finance policy controls.
- Verified: API full suite passed (825 tests) on fresh PostgreSQL schemas. After the final policy replay-authorization guard and approval-tier case were added, the affected API policy test passed again. Mobile full workspace tests, lint, typecheck, and web export passed; the final transport test also covers approval-tier draft payloads.
- Review-driven correction: baseline policy rows seeded by Alembic no longer add an application audit row. Their audit reference is nullable; every runtime-created or published policy change still records a required audit row in the same transaction.
- Remaining edge coverage: identity-link self-link, expiry, conflicting bindings, replayed factor proof, and concurrency cases; approval policy authorization/version-conflict cases; policy mutation rollback assertions.
- Explicit phase boundary remains: no transfer/withdrawal request, approval decision, Wallet PIN execution, hold, ledger posting, or live provider integration.
- Branch commit/push remains outstanding until the final review of the staged repo changes.

## Global Constraints

- `uvse-api` alone owns runtime identity, Finance policy, quotes, persistence, authorization and audit; mobile consumes generated contracts.
- Amounts use positive KES integer minor units; no float/FX. JSON amounts are decimal strings.
- Internal transfer fee is always KES 0.00. External withdrawal fee is KES 0.00 for payout ≤ KES 200.00 and 2% of the full payout above that, rounded half-up to one cent; provider charge is zero.
- Default source-side approval count is one at every amount. No numeric high-value tier is active until explicitly published.
- Identity links never merge Client/Admin personas and never use fuzzy profile matching. Both identities explicitly accept from live business sessions with recent TOTP proof.
- Policy versions and accepted link history are retained. No quote command reserves funds, creates a request, or posts a journal.
- No Django dependency, production database, real email, or live payment rail.

## Review Focus

- Boundary and rounding errors in KES calculations: test KES 0.01, 200.00, 200.01, 201.00, and 1,000.00.
- A policy update between quote creation and later validation: test stale quote rejection and immutable snapshots.
- Inactive or cross-scope executive membership: deny organization quote creation unless an active appointment matches the exact source organization.
- Identity enumeration and takeover: return generic link-request results; only the target identity may accept with current TOTP proof.
- Link conflicts and replay: identities already bound to different person records, expired requests, duplicate acceptance, and self-link must fail without changing either link.

## Files and Responsibilities

- `src/uvse_api/domains/finance/policies/`: fee schedule, approval policy, immutable version/tier models and service.
- `src/uvse_api/domains/finance/quotes/`: quote model, exact quote calculation/snapshot and service.
- `src/uvse_api/domains/iam/persons/`: verified-person, identity-link request/history models and mutual-consent service.
- `src/uvse_api/api/journeys/finance.py`: Client quote create/read/revalidate and platform-policy draft/publish transports.
- `src/uvse_api/api/journeys/identity_links.py`: audience-specific request, pending-list, accept and mutually confirmed unlink transports.
- `src/uvse_api/api/router.py`, `src/uvse_api/infrastructure/database/models.py`, `ownership.json`: route/model ownership registration.
- `alembic/versions/0024_finance_policy_quotes.py`: explicit Finance policy/quote schema and initial default policy versions.
- `alembic/versions/0025_iam_verified_person_links.py`: explicit IAM person/link schema and evidence constraints.
- `tests/test_finance_policies.py`, `tests/test_finance_quotes.py`, `tests/test_identity_links.py`, existing migration and API contract suites: calculation, persistence, authorization, audit and migration evidence.
- `uvse-mobile/packages/api/src/finance.ts`, new `identity-links.ts`, generated OpenAPI contracts, and mobile settings/finance screens: consume policy, quote and mutual-link contracts without enabling money execution.
- `docs/architecture/finance-implementation-traceability.md`, `docs/implementation/finance-audit-notifications-progress.md`: phase status and requirements evidence.

## Tasks

### Task 1: Exact fee and approval policy calculations

**Interfaces:** `calculate_withdrawal_quote(payout_minor: int, *, threshold_minor: int, rate_basis_points: int) -> FeeBreakdown`; `required_source_approvals(amount_minor: int, tiers: tuple[ApprovalTierValue, ...]) -> int`.

- [ ] Add failing unit tests for KES 0 rejection, KES 0.01, 200.00, 200.01, 201.00, 1,000.00, half-up cent rounding, and default one-approval policy.
- [ ] Run `uv run pytest -q tests/test_finance_policies.py` and confirm the new cases fail.
- [ ] Implement pure integer/Decimal-safe calculation in `domains/finance/policies/service.py`; never accept Python `bool` as an integer amount.
- [ ] Run the focused tests and Ruff formatting/lint.

### Task 2: Versioned policies and quote persistence

**Interfaces:** `FinanceFeePolicy`, `FinanceApprovalPolicy`, `FinanceApprovalTier`, `FinanceQuote`; published versions are immutable. Default migration data is withdrawal fee threshold `20_000`, `200` basis points, `half_up`, provider charge `0`, and one source approval with no active amount tiers.

- [ ] Add PostgreSQL migration/model tests proving unique policy versions, valid effective intervals, valid approval tiers, KES-only amount constraints, and immutable published rows.
- [ ] Run focused migration tests and confirm they fail before implementation.
- [ ] Add models, registry and ownership entries plus migration `0024`; seed the default fee and approval policy versions.
- [ ] Verify downgrade refuses when policy/quote evidence exists; test upgrade, seed values and metadata parity on disposable PostgreSQL.

### Task 3: Quote create, read and revalidation API

**Interfaces:** `POST /api/v1/client/finance/quotes`, `GET /api/v1/client/finance/quotes/{quote_id}`, and `POST /api/v1/client/finance/quotes/{quote_id}/validate`. Create accepts operation, authoritative source wallet ID, optional internal destination wallet ID, and positive `amount_minor`; response returns payout, fee, provider charge, total debit, policy versions, required approval count, snapshot digest, and expiry.

- [ ] Add API tests for personal self-wallet, active exact-scope executive source, ineligible role/membership, foreign/frozen destination, wrong audience, malformed amounts, and IDOR.
- [ ] Run those tests and confirm expected failures.
- [ ] Implement quote persistence with immutable amount/source/destination/policy snapshots and a five-minute expiry. Policy publication invalidates only quotes not yet validated/consumed; a policy update never rewrites a quote.
- [ ] Validate current session, wallet state/ownership, live membership/appointment and exact organization scope from DB. Quote calls create no holds, requests, or journal entries.
- [ ] Implement stale/expired quote validation with safe conflict responses and audit events.
- [ ] Regenerate OpenAPI and add mobile transport tests for create/read/validate.

### Task 4: Policy draft and publication authorization

**Interfaces:** platform-grant-only `finance.policy.manage`; Admin routes to read policy history, create/update a draft with expected version, and publish with an effective timestamp and idempotency key. Publishing requires recent TOTP proof, writes an append-only version and audit digest, and does not mutate prior versions.

- [ ] Add role/audience tests: Client, scoped organization Admin, missing/stale platform grant and missing TOTP are denied; authorized platform grant can publish only valid draft state.
- [ ] Run API tests to confirm denial and version-conflict behavior.
- [ ] Implement explicit permission, locked optimistic version transitions, policy validation, audit details containing version/digest only, and quote revalidation behavior.
- [ ] Add approval-tier validation; no threshold is seeded beyond one required source approval for every amount.
- [ ] Add mobile API methods and an Admin policy screen guarded by the server-provided platform authority; do not add transfer-execution controls.

### Task 5: Verified-person mutual identity links

**Interfaces:** `POST /api/v1/{audience}/identity-links` (generic target-email result), `GET /api/v1/{audience}/identity-links/pending`, `POST .../{request_id}/accept`, `POST .../{person_id}/unlink-request`, and `POST .../{request_id}/unlink-accept`. Both link and unlink are explicit, audited, mutually confirmed, and require a live audience-specific business session plus recent TOTP.

- [ ] Add PostgreSQL/API tests for generic response/no account enumeration, wrong target, self-link, same-person idempotence, conflicting person bindings, expired request, wrong audience, inactive identity, missing/replayed TOTP, and mutual unlink.
- [ ] Run failing identity-link tests before implementing schema/service/API.
- [ ] Add stable verified-person and append-only identity-link history using migration `0025`; never update/delete link evidence. Permit a new identity to join one existing person only after both sides accept; reject conflicting existing person records for manual review.
- [ ] Queue a deduplicated private in-app notification to the target identity; do not include sensitive account data in email or leak existence through response.
- [ ] Add Client/Admin Settings UI to review, accept, and request unlink. Keep account personas and sign-in audiences separate.
- [ ] Verify that identity-link decisions are available to future Finance separation-of-duty checks through a narrow IAM-owned read contract, not Finance table imports.

### Task 6: End-to-end contract and phase verification

- [ ] Add policy audit rollback tests and ensure a failed mutation persists neither policy state nor audit.
- [ ] Run `pnpm contracts:generate`, mobile API/settings tests, lint, typecheck, all tests and build.
- [ ] Run the required API lock, Ruff, formatting, mypy, Pyright, architecture, full warning-strict PostgreSQL test suite and `git diff --check`.
- [ ] Run Code Review Graph update, change detection, affected flows and direct source/security review for quote authorization, policy publication, identity-link acceptance, and migrations.
- [ ] Update traceability and progress documents with exact checks, phase limits and remaining Phase 4 work; commit and push API and mobile changes separately to their feature branches.

## Explicit Phase Boundary

Phase 3 provides policy control and cost/approval previews only. It does not create transfer or withdrawal requests, consume quote snapshots, reserve funds, authorize Wallet PIN proofs for movement, execute approvals, post journals, or call M-Pesa. Those remain Phase 4 and Phase 5 work.
