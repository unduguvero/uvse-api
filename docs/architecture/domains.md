# UVSE API modular monolith

One independently deployable FastAPI backend owns the new UVSE platform. [ADR 001](decisions-independent-platform.md) governs architecture and product policy; historical Django source may inform business concepts but supplies no runtime authority or database access.

| Domain | Ownership | Implemented boundary |
| --- | --- | --- |
| IAM | identities, credentials, sessions, audience/purpose, permissions, invitations, onboarding, email verification, TOTP, recovery and standalone Wallet PIN | Identity/Argon2id/restricted sessions, pending bootstrap, selected-authority policy and Phase 3 invitation/signup/consent/email-verification HTTP; activation/business login remain unavailable |
| Organizations | Foundation → Branch → CBO → optional Group → Member; memberships, role/scope assignments and leadership lifecycle | Typed hierarchy, pending provisioning/revocation, scoped authority and PostgreSQL constraints; public routes/activation remain planned |
| Finance | wallets, exact-value ledger, payments and reconciliation | Planned and deferred; no ownership or implementation dependency for mandatory Wallet PIN |
| Compliance | effective legal publication, immutable consent evidence, privacy/retention, optional KYC metadata, private document access and reviewer decisions | Immutable legal publication/current consent implemented; KYC/private assets/review planned and informational, never an access gate |
| Audit | immutable business/security event evidence, redaction, scoped inspection/export | Phase 1 persistence foundation; inspection/export operations planned |
| Notifications | durable delivery outbox use, recipients, delivery attempts, email provider/test sink, inbox/preferences | Encrypted email queue, fenced dispatcher, local sink and TLS SMTP acceptance implemented; receipts/inbox/preferences planned |
| Communications | announcements, meetings and messages | Planned, outside current journey scope |
| Support | scoped support and case management | Planned; historical pilot removed rather than retained as a bridge |
| Analytics | authorized projections and reporting | Planned, outside current journey scope |

A domain owns its use cases and persistence. Routers call services; services enforce policy; repositories provide persistence. Cross-domain calls use public contracts, never another domain's private repository or ORM model. A domain catalog or generated skeleton does not activate routes, migrations, workers or providers.

## Security and data boundaries

- Product audiences are Client and Admin on both delivery platforms. Restricted onboarding is a separate session purpose. Scope IDs and role headers supplied by a client are not authority.
- Every privileged action resolves current assignments/grants and actual resource containment. No generic Member-approval or KYC-approval gate is added to invited onboarding.
- IAM owns MFA/step-up and the complete standalone Wallet PIN lifecycle in `iam.wallet_pin`: policy, validation, hashing, attempts, lockout, change and recovery. There is one authoritative PIN writer; Finance may consume its public verification/step-up contract when financial operations are implemented. Mandatory PIN setup must not depend on wallet provisioning or financial transactions. Readiness requires both verified TOTP/recovery acknowledgement and configured Wallet PIN.
- Compliance owns KYC reviews and private assets. KYC state must not be consulted as an authorization or activation requirement in this release.
- Compliance owns effective legal snapshots and immutable acceptance evidence. Editorial Studio drafts are not authoritative publication or consent.
- Cross-domain effects use a transactional outbox and idempotent handlers. Redis/Celery are transport infrastructure, not authoritative business storage.
- Audit owns the meaning and redaction of evidence; infrastructure provides transaction-safe storage. Outbox payloads contain resource references, not credentials, verification codes, tokens or KYC documents.
- Every mapped table and migration belongs exclusively to this independent FastAPI database. No Django table handover, shadow read, dual write or gateway is permitted.

Operational routes remain unavailable until authentication, assignment/scope policy, persistence, concurrency/failure tests and consumer verification exist. Financial movements require atomic balanced posting, exact money, verified provider evidence and reconciliation; this roadmap does not implement them.

Phase 3 composition and exact route/state boundaries: [invitation signup](invitation-signup.md). The catalog marks IAM/Compliance/Notifications partial; no complete business journey is claimed.
