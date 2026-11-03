# First administrator bootstrap

Status: operator reservation, legal publication, restricted continuation and full
Phase 4 profile/security/confirmation are implemented. There is no public bootstrap
endpoint or default password. Reservation alone grants no business authority.

## Provision once

1. Provision a new API-owned PostgreSQL database and distinct migration/runtime
   credentials. Never point this command at historical or production data for a test.
2. Configure `DATABASE_URL` through the approved local environment or secret manager.
   Review the destination before running `uv run alembic upgrade head`. The command
   expects revision `0002_organization_identity` or later; it does not create tables.
3. Record a real operator UUID and request/change UUID in the access-controlled
   operations record. An operator UUID is attribution by the trusted CLI operator,
   not a client role header or a public API authentication mechanism.
4. Run in an interactive terminal, replacing the placeholders:

   ```sh
   uv run uvse-bootstrap-admin \
     --email first-admin@example.org \
     --operator-id <operator-uuid> \
     --reason-code initial_provisioning \
     --request-id <request-uuid>
   ```

5. Enter and confirm a strong unique password at the hidden prompt. Do not pass
   passwords in argv, shell history, environment examples or a pipe; noninteractive
   input is refused. Only the pending identity/grant UUIDs are printed.
6. Retain the printed identifiers and correlate the `bootstrap.reserved` operator
   audit event with the request UUID. The command creates pending records only.

## Complete and establish the hierarchy

Publish approved current legal documents using the [signup runbook](invitation-signup.md)
before onboarding; no legal text is invented by bootstrap. Configure persistent MFA,
PIN and delivery keys and migrate through head. Retain the long-lived keys as described
in [complete onboarding](../architecture/complete-onboarding.md#configuration-and-operational-boundaries).

In Admin Mobile, resume setup with the created credentials, accept both current legal
versions, request/confirm email verification, save profile, optionally skip KYC, enroll
and verify the authenticator, save and acknowledge its recovery codes, configure the
Wallet PIN, review the exact summary and explicitly confirm. The API activates the
reserved platform grant and issues the initial Admin business session atomically.
The summary truthfully has no organization/invitation yet.

Use the authorized workspace's organization commands to create Foundation, then Branch,
CBO and Group with their actual returned parent IDs. Invitations can then target real
eligible scopes. Do not insert active grants, fake sessions or hierarchy rows manually.
The equivalent API routes and bounded lost-confirmation recovery are in OpenAPI and
the [Phase 4 architecture](../architecture/complete-onboarding.md).

The first business session lasts 15 minutes. Returning login/refresh and general
lost-factor recovery remain later phases; do not deploy this increment as a complete
production account-access lifecycle. A lost confirmation response has a separate
10-minute proof-bound recovery path, not a second bootstrap or cached bearer replay.

## One-time and failure behavior

A database advisory transaction lock plus singleton reservation serializes parallel
attempts. A second successful reservation is rejected with `bootstrap_spent`.
Grant revocation does not reopen bootstrap. Reservation UPDATE/DELETE/TRUNCATE is
blocked in PostgreSQL; FKs retain its identity/grant/audit references.

All effects share one caller-owned transaction. An exception rolls back identity,
credential, pending grant, audit, outbox and reservation; retry is then possible.
A committed result followed by lost terminal output must be investigated through
the operation's audit/request IDs; rerunning must not create another authority.
There is no force/reset flag. This command does not send email or claim delivery.

Protect the database/backup: credential hashes and session digests are sensitive
material even though plaintext proofs are not stored. Runtime credentials must
not own schema DDL or be able to disable triggers. A schema owner can override
these database safeguards and must follow the approved recovery process.

Do not downgrade or delete a reservation to recover access. Break-glass recovery,
verified MFA/PIN resets, later platform-grant administration and account reactivation
remain Phase 6 operations and are currently unavailable; they need attributed,
reviewed procedures rather than silently reopening the bootstrap.
