# Finance, Audit and Notifications traceability

This matrix separates confirmed behavior from planned implementation. A requirement becomes complete only when its API contract, persistence/migration, authorization, audit/outbox, mobile surface and tests are present.

| Requirement | API owner / evidence | Mobile consumer | Acceptance gate | Status |
| --- | --- | --- | --- | --- |
| KES exact amounts; no FX | Finance money, ledger, policy and quote persistence | Shared finance API types | minor-unit and serialization tests | Wallet/ledger and quote amounts implemented; execution not started |
| Personal, Group and CBO wallets | Finance wallets with persisted owner/scope | Client and Admin finance home | unique ownership, scope and projection reconciliation | API read models implemented; client UI reads balances and statements |
| 0 fee on all authorized internal transfers | Quote calculation snapshots zero fee for Group→CBO and CBO→Group | Client transfer preview API | exact quote tests; no journal or movement | Quote only; transfer execution pending |
| Withdrawal fee 0–200 free; >200 2% of full payout | Versioned Finance fee policy and immutable quote | Client quote API | exact boundary tests and immutable historical snapshot | Migration seed, quote calculation and admin-controlled versions implemented; user-facing transfer flow pending |
| All three executive offices may request | Finance reads live public executive appointment authority | Client quote API | exact-scope appointment required; any office is eligible | All offices use the same appointment check; active appointment API and tests implemented |
| Group Leader approves Group-source requests | Organizations assignments + Finance policy | Admin approval queue | deny wrong scope, stale assignment and requester self-approval | Not started |
| CBO Admin approves CBO-source requests | Organizations assignments + Finance policy | Admin approval queue | deny wrong scope, stale assignment and requester self-approval | Not started |
| One default approval; configurable extra distinct steps | Versioned Finance approval policy | Platform-grant-only Admin Finance policy controls | default one source approval; monotonic tier validation | Default tier seeded; draft/publish APIs and authorization implemented; management screen supports versioned fee and approval drafts; no decisions or execution yet |
| No destination-side approval | Quote records only source approval count | Client quote API | Group→CBO quote counts source approval only | Quote only; decision workflow pending |
| Verified cross-account person linking | IAM verified-person, identity binding, mutual request and append-only event tables | Client/Admin Settings linked-account panel | generic request result, KYC verified on both identities, fresh business-session TOTP at request/accept, conflict, audit, notice and mutual unlink | API/migration, transport and Settings panel implemented; additional adversarial/concurrency coverage remains |
| Ledger as accounting truth | Finance ledger (planned) | history/statement | balanced immutable journals and reconciliation | Not started |
| Audit events linked to journals/approvals/provider outcomes | Existing append-only AuditRecord and scoped reader | Admin audit; Client own activity later | command rollback, scope isolation, link verifier | Existing base; finance extension not started |
| PostgreSQL in-app inbox for domain events | `NotificationInboxService`, audience-separated read/read-all/archive API and static allowlisted event copy | Client/Admin notification inbox | dedupe, recipient/audience isolation, persisted read/archive state | API implemented; mobile archive/title rendering pending |
| Resend transactional email | Opt-in `ResendEmailProvider`, encrypted outbox payload, delivery idempotency key, webhook signature verification, digest-only provider event storage and audit | none for delivery; notices in each app | fake transport, idempotency, retry safety, signed webhook and replay tests | API foundation implemented; unmatched event correlation and mobile inbox update pending |
| M-Pesa default provider; provider abstraction | Payment integrations (planned) | Client cash-in/withdrawal | sandbox callback verification and reconciliation | Not started; live off |
| Contributions and partial funding | Finance later phase | Client/Admin contributions | exact obligation allocation and no duplicate settlement | Not started |
| Merry-go-round | Finance later phase | Client/Admin MGR | one payout per round with required source approval | Not started |
| Savings/loans/share capital | Finance later, separate product decisions | Client/Admin product screens | separate accounting, risk and regulatory gate | Not started |

## Explicit current state (Phase 3 implementation)

- `/api/v1/client/finance` and `/api/v1/admin/finance` expose scoped balance, metrics and statement reads. Client quotes support personal withdrawals, executive Group/CBO withdrawals, and Group↔CBO internal transfers. Quotes expire after five minutes, are idempotent, preserve policy snapshots, revalidate live authorization, and never reserve funds or write journal entries.
- Admin Finance policy history, draft and publish routes are platform-grant-only; draft/publish commands are idempotent, require recent TOTP, apply version checks, audit successful mutations and invalidate outstanding quotes under a database advisory lock.
- Client/Admin identity-link routes require current KYC verification for each identity and fresh TOTP proofs, return a generic create acknowledgement, issue recipient-owned in-app notices, retain immutable event evidence, reject conflicting person bindings, and require mutual confirmation for unlink.
- No Finance request/approval lifecycle, Wallet PIN execution proof, journal posting, provider payout or M-Pesa call is implemented yet. The Admin Finance screen exposes policy history/draft/publish only when the business session has `finance.policy.manage`; each mutation requires fresh business-session TOTP and an idempotency key. Settings exposes identity-link request, accept/decline and unlink actions with business-session TOTP proof.
- Existing `append_audit()` requires a caller transaction and restricts details to safe machine values. PostgreSQL rejects audit UPDATE/DELETE/TRUNCATE.
- Notifications routes remain audience-separated and owner-derived. Event copy is static and allowlisted; inbox rows deduplicate per recipient/audience/event. Archive hides an item without deleting its evidence.
- Email delivery supports local, SMTP and explicitly enabled Resend. Resend uses the delivery UUID as idempotency key. The worker has bounded leases, retries and dead-letter handling; provider acceptance remains distinct from delivery. Webhook signatures are checked over raw body with freshness limits, and event bodies are not retained.
- Client/Admin Finance screens render the balance, metrics, transaction search/filter/detail and disabled money movement actions. Grow remains the future location for savings, loans, investments and merry-go-round products. Neither app calls Django or pretends a transaction has happened.
- Reference `undugufcms` and `_local/docs/uvse.zip` are offline design/test-case sources only; they do not establish UVSE implementation status.

## Decisions still represented as configurable policy, not guessed production defaults

- No active numeric high-value approval threshold is defined. Default one source-side approval remains active at all amounts.
- Withdrawal fee above KES 200 is calculated on the full requested payout and uses half-up rounding to a cent; this is the expressly documented starting schedule version and must be visible in the quote.
- Any additional external provider charge is zero until explicitly approved and disclosed.
- Identity matching cannot rely on fuzzy profile similarity. Account link requires strong proof of both identities and explicit confirmation.
- No external provider support or live traffic is claimed before provider products, callbacks and sandbox behavior are verified.
