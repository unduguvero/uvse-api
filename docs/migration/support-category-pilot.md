# Support ticket categories — first read-only parity pilot

Legacy reference: `undugufcms/main` commit `f7a75894be4cee5af13aa905bd059ba791878ff3`.

| Behavior | Django | FastAPI pilot |
| --- | --- | --- |
| Route | GET /api/helpdesk/categories | GET /internal/migration/support/categories |
| Authentication | Django JWTAuth; Web audience in current routing | **Internal migration secret only**; NOT equivalent |
| Persistence | Django ORM | SQLAlchemy Core SELECT over same owned Django table |
| Model | TicketCategory (UUID id, unique name, description, active flag) | No new SQLAlchemy table mapping |
| Response | Array of id, name, description | Same fields, UUID JSON strings |
| Filtering | is_active=True | is_active = true |
| Order | name ascending | name ascending |
| Schema owner | Django migrations | Django migrations (unchanged) |

Source paths: `helpdesk/api/user.py`, `helpdesk/api/__init__.py`, `helpdesk/models.py`, `helpdesk/schemas.py`, `api/api.py`, `users/audiences.py`.

## Safe use only

The pilot is **disabled by default**, hidden from OpenAPI, and not connected to Admin/Client web or Android apps. It is designed only for trusted server-to-server comparison on a disposable, anonymized, **read-only legacy database copy**.

Set `SUPPORT_PILOT_ENABLED=true`, a random 32+ character `SUPPORT_PILOT_KEY`, and `LEGACY_READ_ONLY_DATABASE_URL` using a **separate SELECT-only PostgreSQL user**. The server also executes `SET TRANSACTION READ ONLY` on PostgreSQL connections. Never send the key to a browser or mobile app, or expose the probe on a public interface.

For a disposable copy, provision least-privilege access as the DB owner (replace placeholders):

```sql
CREATE ROLE uvse_pilot_reader LOGIN PASSWORD '<unique-random-dev-password>';
GRANT CONNECT ON DATABASE legacy_copy TO uvse_pilot_reader;
GRANT USAGE ON SCHEMA public TO uvse_pilot_reader;
GRANT SELECT ON TABLE public.helpdesk_ticketcategory TO uvse_pilot_reader;
```

Confirm no other permissions have been granted. Do not reuse writable Django credentials.

Run `uv run pytest -q` for the fixture-backed route/authorization checks and `uv run mypy src/`, `uv run ruff check .`, and `uv run ruff format --check .`.

Then, only in a private development environment, invoke the internal route with `X-UVSE-Migration-Key` and compare its JSON against the legacy Django JWT-authenticated response for the **same** fixture records.

## What remains before public cutover

- Implement actual Django-equivalent JWT/session/audience and member/staff eligibility checks (or a correctly scoped gateway that enforces them).
- Verify error semantics and route-level OpenAPI parity, not only successful JSON.
- Test PostgreSQL read-only role and actual Django test database results.
- Record review/acceptance and gateway rollback procedure.
- Only then route GET /api/helpdesk/categories from Django to FastAPI.

**Status: internal read-only implementation committed; end-user Support endpoint NOT migrated.**
