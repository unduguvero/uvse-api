# Undugu FCMS: Django → UVSE API migration blueprint

**Current owner:** [undugufcms](https://github.com/miannilisso/undugufcms) (Django Ninja, Django REST Framework, Django ORM).
**Destination:** UVSE API (FastAPI, SQLAlchemy, Alembic). **Web applications:** [uvse-web](https://github.com/miannilisso/uvse-web). **Mobile:** dedicated Admin/Client workspace.

This is a **migration plan**, not evidence that any protected route or financial workflow has been migrated.

## Source-to-target mapping

| Django modules | FastAPI domain | Migration gate |
| --- | --- | --- |
| users/models.py, users/api.py, users/audiences.py | iam | Critical: identity, hashes, token audience binding, sessions, MFA, scope |
| organization/models.py, organization/services/membership.py | organizations | High: Foundation singleton, approval history and active CBO membership |
| communications/onboarding_invitations.py | iam/onboarding | High: digest-bound invitations, expiry, verification, safe retries |
| wallets/models.py, wallets/services/ledger.py | finance/wallets, finance/ledger | Critical: idempotency, locking, immutable evidence and exact money |
| wallets/services/registration.py | finance/payments | Critical: verified KES 600 Daraja settlement, fee and referral allocations |
| wallets/providers/daraja.py | integrations/daraja | Critical: callback and independent query verification, late event recovery |
| finance/api/loans.py, finance/api/savings.py, finance/api/mgr.py | finance/loans, savings, merry_go_round | Critical: business policies and settlement |
| communications/models.py, core/notification_email.py | notifications and communications | High: delivery failures, content privacy and onboarding boundary |
| helpdesk | support | Medium: staff scoping and escalation |
| analytics | analytics | Start read-only, enforce auth parity |
| api/api.py, api/mobile_contract.py | api and contract tests | Preserve route, schema, error and audience compatibility |

## Product rules that cannot be lost

- Exactly one Foundation, hierarchy: Foundation → Branch → CBO → optional Group → Member.
- Membership approval, CBO affiliation and optional Group placement with immutable lifecycle history.
- A person can be both a personal Member and an authorized staff operator; Admin context switching does not grant permissions.
- Client access requires approved active member eligibility. Invitation continuation is not a logged-in Client session.
- Admin, Client, Web and restricted Onboarding credentials must have server-enforced audience and scope.
- Provider evidence, KES 600 registration allocation, conditional KES 100 referral credit and MGR policy must reconcile exactly. Do not infer correctness from endpoint success alone.

## Strangler cutover (one capability at a time)

1. Pin and inventory the current Django commit, routes, schemas, permissions, models, constraints, signals, tasks and tests.
2. Write parity tests for normal, denied and failure cases; prepare anonymized restored PostgreSQL data.
3. Implement a matching FastAPI read capability first, with explicit domain ownership and API contract checks.
4. Keep Django the **sole writer and schema migration owner** of its tables during coexistence.
5. Cut over a gateway route only after parity, least-privilege, load and rollback gates pass.
6. Transfer table/operation write ownership to FastAPI once, then baseline SQLAlchemy mappings and Alembic migrations for that owned schema. No competing ORM migrations.
7. For IAM and money movement, prove session cutover, idempotency, locks, ledger reconciliation, retries, late callbacks and redacted audit evidence before enabling writes.
8. Rehearse rollback and operational monitoring; retire corresponding Django capability only after exit criteria are met.

**Pilot:** choose a low-risk, read-only support or analytics endpoint with real resource-scope authorization. Do not start by converting financial settlement or authentication into unprotected demo operations.

The older Django architecture and implementation audit include historical test counts and partial checkpoints; rerun all current gates at the migration source SHA. Neither a prior green test suite nor compiling FastAPI scaffolding proves production cutover readiness.
