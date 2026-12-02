# Operate invitation signup and email

Use only this API's owned PostgreSQL database and migrations. No historical endpoint or table is part of this procedure. Keep runtime and migration credentials separate; runtime credentials must not disable immutable evidence triggers.

## Initial configuration and publication

1. Apply reviewed migrations through `0003_invitation_signup` on the owned database.
2. Supply persistent, independent high-entropy `PROOF_ENCRYPTION_KEY` (Fernet key) and `PROOF_INTEGRITY_KEY` (at least 32 random bytes represented as a high-entropy secret string). Generate them privately using an approved secret manager; do not put values in git, CLI argv, logs or this runbook. API and worker must receive matching values. Missing/invalid keys fail proof operations with 503; no volatile defaults are generated.
3. Obtain approved Privacy Policy and Terms text from the responsible owner. No production text is supplied by migrations or tests. Publish each type using the trusted operator CLI:

   ```sh
   uv run uvse-publish-legal \
     --document-type privacy_policy \
     --version <approved-version> --title 'Privacy Policy' \
     --content-file <approved-utf8-file> \
     --operator-id <operator-uuid> --reason-code initial_publication \
     --request-id <request-uuid>
   ```

   Repeat for `terms_of_service`. Content id/type/version/hash is immutable. Identical current publication is a safe retry; historical-version reuse cannot roll the current pointer backward. The CLI operates before an active administrator exists, resolving the first-admin/first-publication cycle.
4. Provision the pending first administrator using the [bootstrap runbook](first-admin-bootstrap.md). Resume at `POST /api/v1/auth/onboarding/resume` with its credentials and Admin audience, accept current legal documents, then prove email. Later profile/TOTP/PIN/activation are unavailable until Phase 4; do not edit DB rows or seed a business session to bypass them.

## Email worker

Mail is queued in the same transaction as its command. No HTTP command waits for SMTP. Schedule bounded worker batches; only `email.deliver` outbox records are claimed, leaving other domain events for their consumers.

For development/test only, use an explicit private directory:

```sh
uv run uvse-dispatch-email --provider local --local-directory /absolute/private/local-mail --limit 25
```

The directory must be private and owned by the current OS user. Files are 0600 and published atomically with stable delivery UUID names. They contain live invitation/verification proofs: retain only as needed, protect them from sync/backup/public HTTP serving and remove test data after use. Local sink completion means local delivery only.

For configured production/staging SMTP, explicitly select `--provider smtp`. Provide `UVSE_EMAIL_SMTP_HOST`, `UVSE_EMAIL_SMTP_PORT` (465 default), `UVSE_EMAIL_SMTP_SENDER`, optional `UVSE_EMAIL_SMTP_USERNAME` and secret `UVSE_EMAIL_SMTP_PASSWORD`. TLS is mandatory: `UVSE_EMAIL_SMTP_TLS=ssl` (default) or `starttls`; timeout is bounded 1–30 seconds. Use an approved provider and sender identity. No real SMTP provider was exercised during local verification.

```sh
uv run uvse-dispatch-email --provider smtp --limit 25 --lease-seconds 60 --max-attempts 5
```

Results distinguish queued, provider_accepted, local_delivered, dead_letter and cancelled. Provider acceptance is not final delivery. At-least-once sending can duplicate after a crash; stable Message-ID does not provide a universal provider deduplication guarantee. Attempt limits/backoff/lease fencing and secret-payload deletion survive restarts. Reissue/resend creates a fresh link and cancels the previous queued message. Consumed/revoked invites cannot be resent. Authorized invitation detail/history exposes only safe status/events, never mail content or proofs.

Do not rotate/discard proof keys while live messages/challenges/retry windows depend on them. Automated multi-key rotation and provider final-delivery callbacks remain future work. Use approved incident/recovery procedures for key loss; never replace a key silently on each process start.

## Rate-window maintenance

Schedule `uv run uvse-prune-rate-limits --limit 1000` periodically. Repeat bounded batches when the returned count reaches the limit. It removes only expired windows, with locked-row skipping; active windows remain. Monitor table growth, 429s, dead letters and worker lag. Socket-peer budgets assume the deployment boundary controls trusted proxy behavior; arbitrary `X-Forwarded-For` is not accepted as identity.

## Verification and recovery boundaries

Use the full AGENTS.md check set and guarded disposable PostgreSQL before release. Fixtures create random owned schemas and reject non-local/application database targets. Do not run tests against operator/customer/history data.

There is no force activation, unrestricted registration, password reset, TOTP recovery, Wallet PIN recovery, account deletion, business login/refresh or bootstrap reset in Phase 3. Existing-account additional-scope acceptance requires the later authenticated flow. Diagnose missing legal/key configuration and queued delivery through operator evidence; never publish placeholder legal terms or fabricate verification to unblock the UI.

## Add a scope to an existing Admin

An authorized issuer creates an ordinary Admin invitation for the existing Admin's verified email and exact role and organization. Check existing staff assignments and outstanding invitations first. Use a separate authorized issuer. Sending a second invite to the same address does not enroll another identity.

The recipient signs in to Admin, reviews the invitation using `POST /api/v1/invitations/resolve`, and uses a recent authenticator proof to accept it via `POST /api/v1/admin/invitations/additional-assignment/accept`. Submit the delivered proof and returned `expected_revision` in the body and an `Idempotency-Key` header. Use the same key and input to retry a lost response. Never include an invitation proof in an operations receipt.

A successful acceptance activates only the invited assignment on the same identity. The original workspace remains selected. Use `GET /api/v1/auth/workspaces?audience=admin` and the normal workspace switch flow to verify both scopes. Acceptance records the pending placement, exact activation and consumed invitation in one transaction. An existing assignment returns HTTP 409. A stale revision also returns HTTP 409. Reconcile current state before trying again. Expired or mismatched invitations return HTTP 404. Existing Admins use this authenticated route. New Admins complete the standard registration and onboarding flow.
