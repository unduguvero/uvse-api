# Finance, Audit and Notifications decisions

**Status:** accepted implementation direction, 2026-11-12
**Scope:** UVSE FastAPI-owned finance, durable notifications, audit, and organizational approvals.

## Authority and source priority

`uvse-api` owns live identity/session validation, authorization, PostgreSQL persistence, transaction state, ledger truth, audit evidence, and event delivery. `uvse-mobile` is a Client/Admin consumer of generated FastAPI contracts. `undugufcms` and `_local/docs/uvse` are offline reference material. They must not become runtime services, table owners, session authorities, or compatibility layers.

The master implementation prompt is applied as product requirements, with the user's later confirmed decisions included below. Existing ADR 001 remains authoritative for audience separation, KYC and IAM Wallet PIN ownership. No finance wallet table may own or gate the PIN lifecycle.

## Confirmed money and authority rules

- Currency is KES only. API values use exact integer minor units or decimal strings; floating point is prohibited.
- Personal, Group and CBO wallets are scoped to their authoritative owner. The ledger is financial truth; balance projections must reconcile to posted journals and active holds.
- Every internal transfer has KES 0.00 fee. This includes Personal ↔ Group ↔ CBO transfers where the source authority and destination eligibility permit the movement. A receiving organization never approves solely because it is receiving funds.
- Only external withdrawals have a platform fee. Amounts from KES 0.01 through KES 200.00 are free. Amounts above KES 200.00 use a changeable, versioned schedule at 2% of the entire payout amount, rounded half-up to KES 0.01. The amount basis and rounding are stored with every quote/request. Provider charges are zero in user pricing until separately approved and explicitly disclosed.
- Chairperson, Secretary and Treasurer have equal rights to initiate requests only for their current exact Group/CBO appointment. Executive appointment does not confer Admin access or approval authority.
- A Group Leader with a live Group assignment approves Group-source requests. A CBO Admin with a live CBO assignment approves CBO-source requests. Incoming transfer destinations do not approve.
- Default policy requires one independent source-side approval at every amount. Thresholds and additional distinct approvers are supported but inactive until an explicitly reviewed policy is published. A requester cannot approve the request through any linked account or role.
- M-Pesa/Daraja is the default provider adapter. Provider capabilities must be configured and sandbox-verified; live rails remain off by default.
- Resend email and PostgreSQL inbox notifications are delivered from durable domain events. In-app is the persistent source of truth. Email is a private, minimal-content transactional alert that directs the person to authenticate in the proper app. Provider acceptance is not proof of mailbox delivery.

## Identity linking and behavior records

Client and Admin accounts remain separate authorization personas. To support separation of duties and account-level risk review, the platform may link multiple identities to a stable verified person record. Linking requires proof of control of both accounts with recent security verification, an explicit user confirmation, durable audit evidence, and a reversible/conflict-reviewed lifecycle. Do not automatically link on matching name, phone, birth date, or address; those values may be shared, mistyped, recycled, or changed. Do not require optional KYC solely to access onboarding or ordinary account features.

Linked activity is visible to authorized risk, audit, and financial controls for the stated fraud-prevention, separation-of-duties and operational purposes. This is not permission for general behavioral profiling. Persist the minimal relationship and decision evidence needed for the feature; keep raw identity documents and unnecessary profile data outside finance events and notifications.

## Architecture choices

1. Extend the existing immutable `AuditRecord`, transactional outbox, encrypted email queue and recipient-owned inbox. Do not add a competing audit/event/mail system.
2. Finance is a new FastAPI domain with narrow public contracts between domains. Finance owns wallets, holds, policies, transfers, withdrawals, provider intents, journals and reconciliation. IAM remains the only Wallet PIN writer.
3. Commands commit business state, audit evidence, notification inbox rows and outbox work atomically. Transports execute after commit and retry with stable delivery IDs.
4. In-app notifications are recipient/audience scoped, deduplicated per event and recipient, and reference the originating audit/resource record. Emails contain no PIN/MFA data, authentication links, full beneficiary details, or unnecessary amounts.
5. Resend uses its server API idempotency key and verified webhook events; test/fake delivery remains default for local and CI. API and provider error text is reduced to safe machine codes.
6. Personal transfers may settle after a valid member authorization; organization wallet outflows require the snapshotted, source-side approval policy. Provider uncertainty preserves holds and moves the operation to reconciliation rather than assuming success/failure.

## Not included in the first money-moving slice

Contributions, MGR cycles, savings, loans, share capital, interest, FX, overdrafts, and live external rails remain gated behind core ledger, policy, approval, reconciliation, security and provider-sandbox acceptance. Do not expose routes or enabled UI that implies these products work before their contract and accounting rules exist.

## Operations and release gates

- Tests use a guarded disposable local PostgreSQL database and fake/local Resend/M-Pesa transports. Never use production or historical Django databases.
- A production withdrawal fee or threshold change is effective-dated, versioned, reviewed, audited, and applies to new requests only.
- Live email, live M-Pesa credentials, real withdrawals, production release, and merge to `main` are separate gated actions and are not activated by this ADR.
- Kenyan legal/regulatory review is required before real-money activity; no prototype readiness implies authority to launch regulated services.

## Evidence sources

- [ADR 001](decisions-independent-platform.md)
- [Architecture domain status](domains.md)
- [Audit and notification implementation plan](../implementation/finance-audit-notifications-progress.md)
- User requirements: `_local/docs/UVSE_Finance_Audit_Notifications_Implementation_Master_Prompt_2026-11-12.md`
