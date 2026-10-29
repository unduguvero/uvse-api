# Foundation storage and transaction operations

This increment implements storage primitives, not an email provider, inbox,
invitation service or business authentication endpoint. Apply
`alembic upgrade head` only against the independent API database.

## Schema and privilege boundary

Revision `0001_foundation` creates `uvse_audit_record`, `uvse_outbox` and
`uvse_idempotency_record`. Ownership manifest version 2 permits only explicitly
declared new `uvse_` tables and does not support historical table handovers.

PostgreSQL triggers reject audit UPDATE, DELETE and TRUNCATE. An operator with
schema-owner or superuser DDL authority can change/drop these protections; do
not grant those privileges to application or worker roles. Keep migration
credentials separate from runtime credentials. The explicit downgrade destroys
foundation records and is tested only in disposable schemas; it is not a
production data-recovery procedure.

Actor UUIDs in this foundation are evidence references, not proof of an identity
or authorization. Later IAM/Organization services must resolve authenticated
actors and scope before producing records. No operational provider is installed
by creating these tables.

## Command transactions

Use `infrastructure.database.transactions.unit_of_work(engine)` or an equivalent
caller-owned SQLAlchemy transaction. Business state, mandatory audit append,
outbox enqueue and idempotency result must commit or roll back together.
The primitive services flush but do not independently commit. Let command
exceptions escape the transaction boundary so that failed changes roll back.

`execute_once` binds principal, operation and key digest and serializes concurrent
first attempts with a PostgreSQL transaction advisory lock. Include authoritative
target and scope identifiers in the fingerprinted payload. Matching calls replay
the stored safe successful response; changed payloads conflict. Commands must not
commit, perform provider I/O or emit nontransactional side effects inside this
callback.

This general replay primitive is deliberately unsuitable for credential, OTP,
PIN or token issuance commands: its response storage is not an encrypted secret
store. Future security domains must define appropriate one-use proof/recovery
semantics. `safe_json` is a bounded secondary secret-key guard, not a general
PII classifier; each domain must still construct an allowlisted response.

## Audit and reference events

`append_audit` accepts fixed actor/action/resource/request/outcome fields and
allowlisted scalar machine metadata. Do not place free-form messages, email,
passwords, PIN values, TOTP/recovery material, tokens or document contents there.
An outbox event contains its audit reference and resource identifiers only.
Workers will need an explicit domain handler to read authorized material and
render a notification. No production legal content or provider secret is bundled.

## Outbox leases

1. In a short transaction, `claim_events` locks due rows with SKIP LOCKED and
   returns immutable event leases. Commit that transaction before external I/O.
2. A future dispatcher sends with a stable event/provider dedupe reference.
   Delivery is at least once: a crash after sending and before acknowledgement
   may cause a resend. Consumers/providers need idempotent handling.
3. In another transaction, acknowledge or retry using the exact lease token.
   The row is locked and database wall-clock expiry is checked after lock
   acquisition. Expired/reclaimed tokens cannot finish an event.
4. Retry stores a bounded machine error code with exponential delay from five
   seconds, capped at one hour. Default attempt budget is five claims. Exhaustion
   or repeated lease loss eventually dead-letters the event.

Locked model state is refreshed from the database, including when callers reuse
a Session with expiration disabled. An event marked `sent` means the handler
acknowledged processing/provider acceptance; it is not proof of final delivery.
Provider receipt verification, reconciliation, manual retry APIs and inboxes are
later features. Do not start a worker that acknowledges events without a real
handler.

## Verification and test isolation

`UVSE_TEST_DATABASE_URL` must identify disposable localhost PostgreSQL database
`uvse_foundation_test`, without URL query overrides. The fixture also rejects
libpq environment routing overrides (`PGHOSTADDR`, `PGSERVICE`, `PGSERVICEFILE`,
`PGSYSCONFDIR`) before connection. Each test creates and removes only its own
random schema and injects that connection into Alembic.

Run the full suite with that variable configured to exercise migrations,
metadata drift, constraints, immutable audit, rollback, duplicate command races,
lease expiry during lock waits and cached-session retry counts. Without it,
PostgreSQL tests skip; a passing mock/unit suite alone is insufficient evidence.
CI configures PostgreSQL 17. The initial local verification used a separately
started disposable PostgreSQL 16.2 process because Docker access was unavailable.
Do not point the fixtures at application or historical databases.
