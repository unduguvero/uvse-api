# Finance, Audit and Notifications implementation progress

**Updated:** 2026-11-12
**API branch:** `feat/finance-audit-notifications` (Phase 1 base `f73b934`)
**Mobile branch:** `feat/finance-audit-notifications` (Phase 1 base `7e64858`)
**Live services:** Resend and M-Pesa disabled; no production database or real customer delivery used.

## Phase status

| Phase | Status | Evidence / remaining gate |
| --- | --- | --- |
| 0. Source audit, contracts and decisions | Complete | Current API/mobile source, graph, offline legacy reference, `_local/docs/uvse` and `uvse.zip` inspected; decision ADR and traceability matrix added; baseline recorded. |
| 1. Audit and Notifications foundations | Complete | Resend adapter (disabled by default), signed webhook ingestion with replay protection and late-event correlation, generic audience-scoped inbox/archive API, safe finance copy, outbox email delivery and migrations 0021–0022 implemented. API and mobile gates passed on the final phase changes. |
| 2. KES ledger, wallets, holds, reconciliation base | Complete | Exact KES minor-unit helpers; Finance-owned account/journal/wallet/balance/hold/reconciliation tables and migration 0023; balanced source-idempotent append-only postings; concurrent hold reservation; posted and held projection reconciliation; authenticated Client self-wallet and scoped Admin CBO/Group reads; metrics, statement search/filter/pagination; Client/Admin Finance UI and Grow product boundary. Money movement remains disabled. See phase plan for evidence. |
| 3. Authorization, fee policy and quote workflows | Not started | Finance policy and versioned quotes absent; identity linking required for person-level self-approval prevention. |
| 4. Internal transfers and organization approvals | Not started | No transfer/approval endpoints or mobile request/approval UI. |
| 5. Withdrawals and M-Pesa sandbox | Not started | No payment adapter; real rails remain off. |
| 6–8. Contributions, MGR, regulated products | Not started | Blocked behind earlier accounting/security gates and product/regulatory decisions. |
| 9. Release readiness | Not started | Requires full cross-repo UAT, operational readiness and explicit release approval. |

## Baseline before implementation

| Repo | Base commit | Check | Result |
| --- | --- | --- | --- |
| API | `fab199321c89fdc478be192c695c0fa154ba3234` | `uv lock --check` | Pass |
| API | same | `uv run ruff check .` | Pass |
| API | same | `uv run ruff format --check .` | Pass; 265 files |
| API | same | `uv run mypy src/` | Pass; 158 source files |
| API | same | `uv run pyright` | Pass; 0 errors/warnings/information |
| API | same | `uv run python scripts/check_architecture.py` | Pass |
| API | same | `uv run pytest -q` | 138 passed, 624 skipped; guarded PostgreSQL URL was absent |
| Mobile | `eb04841ea7926a2aa492ce1e94e52f6c62163623` | `pnpm contracts:check` | Pass |
| Mobile | same | `pnpm lint` | Pass; all 9 packages |
| Mobile | same | `pnpm typecheck` | Pass; all 9 packages |
| Mobile | same | `pnpm test` | Pass; all 16 Turbo tasks (baseline run emitted transient pnpm bin-creation warnings) |
| Mobile | same | `pnpm build` | Pass; Client/Admin web exports completed |

For this phase, a separate disposable PostgreSQL 17 container (`uvse-finance-test-postgres`) was created on localhost port 5547 and is used only through schema-isolated tests. It contains no production or historical data and must be stopped after verification. The full API suite passed with PostgreSQL enabled.

## Source-backed boundaries

- Existing executive appointment models are separate from Admin assignments and contain the three offices, but Finance does not consume them yet.
- Existing API audit, outbox, delivery and inbox should be extended in place.
- Existing Admin and Client audience/session checks remain mandatory. The current mobile Finance screen is intentionally unavailable.
- Resend is an opt-in transport; webhook verification is disabled until `RESEND_WEBHOOK_SIGNING_SECRET` is configured. Provider events store only a digest, allowlisted type, provider identifiers and audit reference. Emails use static copy and authenticated deep links.
- The complete legacy/Django audit is recorded in `_local/docs/audits/uvse-user-journeys-audit.md`; no legacy runtime calls, tables, auth or migrations are permitted here.

## Change log

- 2026-11-12: Started Phase 0 on feature branches. Read the current implementation prompt, API/mobile source, local reference docs and offline legacy source. No code was modified before the baseline was captured.
- 2026-11-12: Completed Phase 0. Added the UVSE-specific finance/audit/notifications ADR, requirements traceability and phase status. Product decisions preserve Client/Admin personas while requiring a verified person link for separation-of-duties checks; identity similarity alone is insufficient.
- 2026-11-12: Completed Phase 1. The provider worker correlates signed Resend events that arrive before the send receipt; audit records preserve both receipt and later correlation. Full API suite passed with PostgreSQL enabled (771 passed); the final focused notification/provider/webhook and inbox isolation tests passed (14 passed), including a transactional webhook rollback case added after the full run. Ruff, formatting, mypy, Pyright, architecture checks and diff checks passed. Mobile OpenAPI generation, lint, typecheck, complete tests and web exports passed; notification-specific Admin/Client navigation tests each passed.
- 2026-11-12: Implemented Phase 2 ledger and wallet reads on both feature branches. API now uses KES integer minor units with exact string JSON representation, an immutable double-entry journal and wallet projections, audited idempotent provisioning, holds that lock wallet balances, and non-repairing reconciliation for posted/held drift. Client reads only its personal wallet; Admin selects only current or authorized descendant CBO/Group wallets. Mobile Finance now shows available/posted/reserved values, 30-day in/out metrics, transaction search, direction filters and transaction detail expansion. Transfer/deposit/withdrawal actions remain disabled until the later approved transfer and provider phases. Savings, loans, investments and merry-go-round are assigned to Grow.
- 2026-11-12: Completed Phase 2 verification. API `uv lock --check`, Ruff lint/format, strict mypy, Pyright, architecture checks and `git diff --check` passed; PostgreSQL-backed `uv run pytest -q` passed (808 tests). Mobile contracts, lint, typecheck, tests and Client/Admin web exports passed. Graph review identified high impact across the Client/Admin finance read paths; source review and direct tenant-scope, balance, idempotency, rollback, append-only, hold and reconciliation tests passed. The graph index remained anchored to the last commit and did not index staged changes, so its reported test gaps were checked against source/test coverage directly. No native device screenshots were captured for this phase.

## Next implementation work

1. Finance authorization and product policy: verified person linking, source-scope request rights, separation of duties, versioned fee and approval policies, and quote lifecycle. Internal KES transfers have zero fee; withdrawals use the editable 0-KES-free then 2% fee rule.
2. Internal transfer request, approval, posting and notifications. Equal executive offices can initiate; configured thresholds may require additional approvals; one approval is sufficient by default; Group Leaders can approve Group-to-CBO transfers; destination approval is not required.
3. Withdrawals, provider-neutral payment boundary, M-Pesa sandbox callbacks and reconciliation. Live rails remain disabled.
4. Implement savings, loans, investments and merry-go-round products on Grow, after their accounting, security and legal gates.
