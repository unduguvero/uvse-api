# First administrator bootstrap

Status: pending operator provisioning plus Phase 3 legal publication, restricted
credentials resume, consent and email verification are implemented. Profile/security
and final activation still require Phase 4.
There is no public bootstrap endpoint, automatic active administrator, default
password, business-session issuer or Django authentication dependency.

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

Email verification, current legal acceptance, required profile, verified TOTP,
recovery acknowledgement, Wallet PIN and exact-version final confirmation remain
required. KYC does not block activation. The later activation orchestrator must
activate eligible pending grants atomically from real evidence; never edit rows
to simulate completion. Until that journey lands, provisioned identities cannot
enter an administrator workspace.

Phase 3 supplies a credentials-based restricted continuation for this
precreated identity and an attributed operator publication path for the initial
approved legal versions. See the [signup runbook](invitation-signup.md). Otherwise requiring an active administrator to publish
the documents needed by the first administrator would create a bootstrap cycle.
No legal content is invented or published by this Phase 2 command.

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
