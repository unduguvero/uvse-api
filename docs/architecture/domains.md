# UVSE API modular monolith

One independently deployable FastAPI backend with explicit business-domain ownership, not a service per frontend application.

| Target domain | Features | Legacy source |
| --- | --- | --- |
| IAM | users, roles, policies, sessions, MFA, onboarding | users and onboarding parts of communications |
| Organizations | Foundation, Branch, CBO, optional Group, memberships and leadership | organization |
| Finance | wallets, ledger, transactions, payments, loans, savings, merry-go-round | finance and wallets |
| Notifications | inbox, templates, preferences, device registration, push, email, SMS | parts of communications and core |
| Communications | announcements, meetings, direct messages | communications |
| Support | tickets, escalations, SLAs | helpdesk |
| Analytics | metrics and reporting | analytics |

A feature may begin with router, schemas, service, repository and models, adding events and Celery tasks where needed. The transport layer calls services; services own business rules; repositories implement persistence. Use explicit contracts for cross-domain calls.

## Ownership and security

- A domain owns its persistence and use cases. No cross-domain repository imports.
- Financial posting uses explicit atomic transactions, exact monetary values, idempotency keys and append-only evidence; never balance-only mutation with unverified counterparty effects.
- Cross-domain events use a transactional outbox and idempotent handlers.
- An API route cannot be activated until authorization, data ownership and contract tests are complete.
- One identity may have Member and staff personas. Admin, Client, Web and restricted Onboarding audiences must be enforced by backend policy; a frontend application is never the authority.
- Finance and IAM must not be created as illustrative, unprotected CRUD endpoints.
- Redis and Celery are infrastructure, not authoritative financial storage.
- All table mappings and Alembic migrations require an ownership handover from the Django system of record.
