# Own-session management

Business identities can inspect and secure their own sessions using a currently
valid access bearer. These identity self-service routes do not depend on current
legal consent, selected membership/assignment authority, ancestor availability,
KYC, or tenant role permissions. They require an actual current business session
of the submitted audience. Restricted purposes receive 403; absent, expired,
retired, refresh or wrong-audience access credentials receive 401. Existing
restricted-safe `/auth/logout` remains available separately.

| Route | Contract |
| --- | --- |
| `GET /api/v1/auth/sessions` | Required `audience`, optional UUID `cursor`, `limit` defaults to 50 and is bounded to 1–100. Returns `items` and nullable `next_cursor`. |
| `POST /api/v1/auth/sessions/{session_id}/revoke` | Strict `{audience}`. Only this identity's same-audience business target, including the current session. Returns 204. Foreign, missing, wrong-audience and restricted targets share generic 403. An already revoked target adds no duplicate effects; any historical unmarked refresh family still closes. |
| `POST /api/v1/auth/sessions/logout-all` | Strict `{audience}` authenticates the source. Explicitly signs this identity out of **Client and Admin, all devices and all purposes**, and increments identity security version once. Returns 204. The retired source cannot replay the command. |

Listing uses UUID ascending keyset order, selects only this identity's requested
business audience, and includes revoked and legacy access-only sessions. Cursors
are ordering positions, with no target existence or ownership lookup. Pages are
read-committed metadata, not a snapshot guarantee across requests. Reading does
not advance activity or refresh timestamps.

Safe fields are session ID, audience, literal business purpose, current marker,
creation/access expiry, nullable refresh-family ID, last refresh, idle/absolute
refresh expiry, nullable self-declared device ID/label/platform, revocation time,
and status. Tokens, digests, security versions, MFA/factor evidence, selected
roles/scopes, IP, User-Agent and provider details are excluded. Device values are
actual persisted display metadata; new metadata inputs belong to the native
credential-consumer increment.

Status follows the logical credential family. Revoked flags or obsolete session
security version produce `revoked`. Otherwise, elapsed family idle/absolute
expiry produces `expired`; legacy rows use access expiry. A live family with
expired access remains `active`, with access expiry returned separately. Status
does not assert current legal or tenant business eligibility.

Operations require a caller-owned transaction and lock identity, relevant owned
sessions in UUID order, then existing families in UUID order. Listing locks only
the source, rather than every historical target. Immutable source credential,
generation, creation/expiry, owner and family snapshots are checked after page
queries or mandatory effects using PostgreSQL wall-clock time. Refresh cannot
silently upgrade a retained actor. Refresh and revocation serialize through the
same identity/session locks; all lineage stays retained.

Each mutation runs in a savepoint. Logout-all revokes every owned session/family
regardless of audience, purpose, historical security version or prior state,
then increments the identity version exactly once. Current version checks
invalidate outstanding login, setup and completion-recovery evidence without
rewriting challenge history. One `sessions.logged_out_all` aggregate user audit
and outbox event refer to the identity, with allowlisted count/audience/version/
reason details. One public Notifications static notice seals the recipient and
kind; its own `email.queued` audit and `email.deliver` event are additional
mandatory records. There is no per-session email loop.

The final fence permits the intended self-revocation and version+1 only, requires
all selected sessions/families revoked, preserves original credential/family
bindings, and rejects expiry during effects. Audit, outbox, notice or late-fence
failure rolls back the entire command even when a domain caller catches the
error and commits its outer transaction. No command commits internally.

Expired access cannot use refresh or login proof as a management bearer. If
refresh cannot meet current business readiness, fresh password/TOTP is the
existing remedy. These additive API routes do not implement a browser refresh-token
store. Workspace switching uses a separate fresh-TOTP command that retires the
source session and family while issuing a pair bound to one revalidated target.
