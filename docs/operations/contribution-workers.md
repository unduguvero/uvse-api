# Contribution and email workers

The API stores contribution reminder and recurring-cycle work durably. It also
stores email delivery intents in the transactional outbox. These systemd units
provide bounded, repeatable invocations; they do not enable themselves.

## Install prerequisites

Before installation, confirm the deployment host, service account, checkout
path, database, Resend sender/domain and alert destination with the service
owner. The unit files assume:

- A dedicated `uvse-api` user and group.
- The release checkout and virtual environment at `/srv/uvse/uvse-api`.
- A root-owned `/etc/uvse/uvse-api.env` readable only by the service account.
- `DATABASE_URL`, `PROOF_ENCRYPTION_KEY`, `PROOF_INTEGRITY_KEY`,
  `UVSE_EMAIL_RESEND_ENABLED=true`, `UVSE_EMAIL_RESEND_API_KEY` and
  `UVSE_EMAIL_RESEND_SENDER` set in that environment file.
- Production-only provider credentials and HTTPS callback configuration. Never
  point these services at `_local/assets/.env` or `scripts/e2e/.env`.

Install the two unit/timer pairs from `ops/systemd/` under
`/etc/systemd/system/`. If deployment paths differ, use a systemd drop-in to
change `User`, `Group`, `WorkingDirectory`, `EnvironmentFile` and `ExecStart`.
Then run `systemctl daemon-reload` and inspect `systemd-analyze verify` output.

The contribution timer prepares due recurring cycles and dispatches at most
100 prepared cycles and 200 reminders per run. The email timer dispatches at
most 100 queued messages. A nonzero command result is recorded by systemd and
prevents the run from being reported as successful. The APIs recheck each
target's current state, membership, assignment and balance before creating a
notice, so duplicate timer runs do not duplicate reminder or cycle actions.

## Merry-Go-Round payout worker

The API package also provides `uvse-dispatch-merry-go-round-payouts --limit 25`.
It repairs missing enqueue records for fully funded cycles, claims fenced payout
jobs, reconciles the cycle ledger and scheduled recipient's own obligation, and
posts only the isolated cycle pot. Posting, job completion, audit, outbox and
participant inbox/email notices share a database transaction. An unavailable
recipient wallet is held for scoped review. The bounded command is not attached
to a systemd timer in this checkout, and has not been deployed or enabled. Any
future schedule needs a separately reviewed unit, cadence, host monitoring and
release approval; this documentation does not enable real-money services.

## Enable only after deployment approval

The repository only contains installable artifacts. No service or timer has
been installed, enabled or started here. After prerequisites and alerts are
approved, an operator can enable the timers with:

```sh
sudo systemctl enable --now uvse-contribution-workers.timer uvse-email-outbox.timer
```

Rollback by disabling the timers; do not delete pending rows. A subsequent
bounded run can safely resume due work after the underlying fault is corrected.

## Monitor

Run `uvse-check-contribution-workers` from the release environment. It checks
that both timers are active, reads pending reminders, due cycle starts,
past-deadline active cycles and queued-email age in a read-only transaction, and
exits nonzero when a threshold is exceeded. A local database-only check is:

```sh
uvse-check-contribution-workers --database-only
```

Review last-run records and failure details with:

```sh
systemctl list-timers --all 'uvse-*'
journalctl -u uvse-contribution-workers.service -u uvse-email-outbox.service --since today
```

Configure the host's monitoring system to alert on a nonzero check, an inactive
timer, or repeated service failure. This repository does not choose or contact
an alert destination. A host and alert destination are still required before
these workers count as operational.
