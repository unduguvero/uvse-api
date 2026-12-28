# HCode API and worker supervisor

The Dockerfile copies `uvse-hcode-service.py` into the runtime image as an
optional start command. The default image command remains
`python -m uvse_api.server`, which starts the API only.

## Supervisor behavior

Selecting `python /app/uvse-hcode-service.py` starts the API and then runs
bounded worker commands sequentially. It targets a one-minute cycle. A batch
that takes longer than a minute is followed by the next batch immediately. Each
worker is stopped after 45 seconds. The supervisor always invokes
`uvse-expire-finance-requests` and `uvse-prune-rate-limits`. Request expiry can
mark due pending internal-transfer requests expired, release their reserved
holds, and create audit, inbox and email-queue records. It requires the API
database and proof encryption and integrity keys. Configure the database
environment name recognized by that exact image revision, then confirm API
readiness before starting the supervisor.

The contribution scheduler, Merry-Go-Round payout dispatcher and contribution
reminder dispatcher run only when `UVSE_HCODE_CONTRIBUTIONS_ENABLED=true`.
Setting `UVSE_EMAIL_RESEND_ENABLED=true` schedules the Resend email dispatcher.
The dispatcher requires its Resend settings and exits with an error if they are
missing. Contribution scheduling, payouts, reminders and email delivery can
change application state. Each command has a bounded batch and the supervisor
suppresses worker stdout and stderr, logging only command names and exit
results.

## Selecting the supervisor

Use this start command only for a deployment that has been explicitly approved
for the worker effects above and has reviewed database, encryption-key,
provider, monitoring, rollback and capacity requirements. Changing an HCode
start command changes runtime behavior. It does not promote source or authorize
provider use.

Before selecting it, record the exact API image/source SHA and review the
effective worker flags without reading secret values. Confirm that the database
binding, Redis requirement, required proof keys, migration head, API
`/health/ready`, monitoring and rollback command match the candidate. HCode's
`/health/live` check establishes process liveness only. The supervisor does not
establish that its child worker jobs succeeded or that the API database and
Redis are ready.

When approved for a specific candidate, use the runtime command
`python /app/uvse-hcode-service.py`. Revert the runtime command to
`python -m uvse_api.server` to stop scheduling these workers while leaving the
API process running. Follow the existing release procedure to bind the change
to an image or source digest and verify the observed deployment and rollback.
