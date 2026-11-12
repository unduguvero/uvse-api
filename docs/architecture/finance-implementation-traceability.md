# Finance, Audit and Notifications traceability

This matrix separates confirmed behavior from planned implementation. A requirement becomes complete only when its API contract, persistence/migration, authorization, audit/outbox, mobile surface and tests are present.

| Requirement | API owner / evidence | Mobile consumer | Acceptance gate | Status |
| --- | --- | --- | --- | --- |
| KES exact amounts; no FX | Finance money and ledger (planned) | Shared finance API types | minor-unit and serialization tests | Not started |
| Personal, Group and CBO wallets | Finance wallets (planned) | Client and Admin finance home | unique ownership, scope and projection reconciliation | Not started |
| 0 fee on all authorized internal transfers | Finance transfer/ledger | Client transfer/receipt | Personal↔Group↔CBO zero-fee conservation matrix | Not started |
| Withdrawal fee 0–200 free; >200 2% of full payout | Versioned Finance fee policy | Client quote/confirmation | boundary examples and historical snapshot tests | Not started |
| All three executive offices may request | Organizations contracts already model appointments; Finance consumes public authorization contract | Client executive finance | active exact-scope office matrix; equal office behavior | Appointment: implemented; finance use: not started |
| Group Leader approves Group-source requests | Organizations assignments + Finance policy | Admin approval queue | deny wrong scope, stale assignment and requester self-approval | Not started |
| CBO Admin approves CBO-source requests | Organizations assignments + Finance policy | Admin approval queue | deny wrong scope, stale assignment and requester self-approval | Not started |
| One default approval; configurable extra distinct steps | Finance approval policy | Admin policy/decision state | default single approval; tier tests; distinct-person uniqueness | Not started |
| No destination-side approval | Finance transfer workflow | Recipient receipts | Group→CBO requires Group source decision only | Not started |
| Verified cross-account person linking | IAM identity link capability (not present) | onboarding/account settings | mutual proof, audit, conflict and unlink lifecycle | Not started; design recorded |
| Ledger as accounting truth | Finance ledger (planned) | history/statement | balanced immutable journals and reconciliation | Not started |
| Audit events linked to journals/approvals/provider outcomes | Existing append-only AuditRecord and scoped reader | Admin audit; Client own activity later | command rollback, scope isolation, link verifier | Existing base; finance extension not started |
| PostgreSQL in-app inbox for domain events | `NotificationInboxService`, audience-separated read/read-all/archive API and static allowlisted event copy | Client/Admin notification inbox | dedupe, recipient/audience isolation, persisted read/archive state | API implemented; mobile archive/title rendering pending |
| Resend transactional email | Opt-in `ResendEmailProvider`, encrypted outbox payload, delivery idempotency key, webhook signature verification, digest-only provider event storage and audit | none for delivery; notices in each app | fake transport, idempotency, retry safety, signed webhook and replay tests | API foundation implemented; unmatched event correlation and mobile inbox update pending |
| M-Pesa default provider; provider abstraction | Payment integrations (planned) | Client cash-in/withdrawal | sandbox callback verification and reconciliation | Not started; live off |
| Contributions and partial funding | Finance later phase | Client/Admin contributions | exact obligation allocation and no duplicate settlement | Not started |
| Merry-go-round | Finance later phase | Client/Admin MGR | one payout per round with required source approval | Not started |
| Savings/loans/share capital | Finance later, separate product decisions | Client/Admin product screens | separate accounting, risk and regulatory gate | Not started |

## Explicit current state

- `/api/v1` has no Finance endpoints; `test_health.py` verifies the Finance transactions path is not exposed.
- Existing `append_audit()` requires a caller transaction and restricts details to safe machine values. PostgreSQL rejects audit UPDATE/DELETE/TRUNCATE.
- Notifications routes remain audience-separated and owner-derived. Event copy is static and allowlisted; inbox rows deduplicate per recipient/audience/event. Archive hides an item without deleting its evidence.
- Email delivery supports local, SMTP and explicitly enabled Resend. Resend uses the delivery UUID as idempotency key. The worker has bounded leases, retries and dead-letter handling; provider acceptance remains distinct from delivery. Webhook signatures are checked over raw body with freshness limits, and event bodies are not retained.
- Client/Admin Finance screens render unavailable actions. They do not call Django or pretend a transaction has happened.
- Reference `undugufcms` and `_local/docs/uvse.zip` are offline design/test-case sources only; they do not establish UVSE implementation status.

## Decisions still represented as configurable policy, not guessed production defaults

- No active numeric high-value approval threshold is defined. Default one source-side approval remains active at all amounts.
- Withdrawal fee above KES 200 is calculated on the full requested payout and uses half-up rounding to a cent; this is the expressly documented starting schedule version and must be visible in the quote.
- Any additional external provider charge is zero until explicitly approved and disclosed.
- Identity matching cannot rely on fuzzy profile similarity. Account link requires strong proof of both identities and explicit confirmation.
- No external provider support or live traffic is claimed before provider products, callbacks and sandbox behavior are verified.
