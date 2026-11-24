# Reusable local UI E2E database

This fixture was prepared as a persistent PostgreSQL database for synthetic
Client/Admin journeys. It uses the repository's Alembic migrations and normal
API authentication and authorization. In this workspace its restored volume is
retained for read-only inspection only. It is not production data and must
never be pointed at a shared, staging, or production database.

> **Preserved-volume safety:** In the current workspace, the existing `uvse_e2e`
> volume is retained for read-only inspection. Do not run the setup, migration,
> seed, login/refresh verifier, or device journeys below against that volume;
> those steps can alter schema, fixture state, sessions, or audit history. Run
> mutating flows only against a separately provisioned, explicitly guarded
> disposable database. The current scripts target the reusable local fixture,
> so they are not authorized for mutating use against the restored volume.

## Start and keep data

Run `scripts/e2e/start-db.sh`. The script creates private local API/database
secrets once, then starts PostgreSQL 17 on `127.0.0.1:5546` with a named Docker
volume. Restarting or recreating the container preserves the seeded users and
data. To initialize the schema, run these commands from `uvse-api`:

```sh
set -a
. scripts/e2e/.env
set +a
uv run alembic upgrade head
```

Run `scripts/e2e/start-api.sh` to migrate, seed once, and serve the API on port
8100. The script is guarded to the local E2E database. It binds the API to
`0.0.0.0` for a phone on the same trusted local network; PostgreSQL itself
remains bound to loopback. For a USB connected device, `adb reverse tcp:8100
tcp:8100` allows a development build using `http://127.0.0.1:8100`. Never expose
this local API to an untrusted network.

Run `uv run python scripts/e2e/verify_database.py` in another shell with
`scripts/e2e/.env` loaded. It exercises password/TOTP login, each role's
selected workspace, Client/Admin inbox, scoped audit and KYC queues, own
sessions, and refresh rotation for every seeded account.

The idempotent seed also prepares a Group placement review item for Hermes,
the direct CBO member, under Artemis's Ithaca Group assignment. Approving it
through the Admin app updates Hermes's membership and retains the reviewed
request and audit history. Re-running the seed preserves that completed state;
it does not roll back an approval or recreate credentials.

## Fixture accounts

The database is seeded once with synthetic Greek-mythology
identities and a Foundation → Branch → CBO → Group hierarchy. Credentials and
TOTP enrollment material are local-only and are written to the ignored
`scripts/e2e/.state/` directory. Seed setup uses Argon2id password hashes,
encrypted authenticator seeds, digest-only recovery codes, accepted current
legal documents, and ordinary API sessions. Use the login screen for device
verification; do not add test-only authentication bypasses.

Each identity belongs to exactly one account class. `hera.foundation`,
`athena.branch`, `apollo.cbo`, `artemis.group`, and `zeus.platform` are Admin
accounts and must be tested in the Admin app. `persephone.member` and
`hermes.member` are Client accounts and must be tested in the Client app. A
person who needs both administrative and member access must use two separately
invited email identities. PostgreSQL rejects any identity that is assigned to
both classes, and login cannot issue a business session for the other app's
audience.

Persephone also has one synthetic, encrypted `national_id_front` document pending
review. It is generated as visibly fake test artwork and contains no real ID
data. Foundation, Branch and CBO Admin scopes can review it; the Group Leader
scope is denied. The fixture keeps it pending when seeding is repeated, and a
reviewed document can be resubmitted through the ordinary Client API for a
later review run.

The seed command can be run again safely; it verifies the existing seed and
does not create new identities or rotate credentials. If setup was interrupted
before the account file was written, inspect the database first. Do not reset
the persistent volume automatically.

Every active wallet in this dedicated E2E database receives one synthetic
KES 1,000.00 funding journal. It is balanced against a clearly named local
test funding asset, linked to an `e2e.wallet.funded` audit record, and keyed by
wallet ID so rerunning the seed does not credit it again. Newly provisioned
wallets receive the same one-time seed on the next safe seed run. This is test
ledger data only; it is not a Daraja deposit, provider settlement or production
funding. The funding behavior is guarded by the same local database check as
the rest of the seed.

To preserve data, stop the database with `docker compose -f compose.e2e.yaml
stop`. Do not use `down -v` for routine cleanup; that removes all fixture data.
