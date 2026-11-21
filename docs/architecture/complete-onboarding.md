# Complete independent onboarding (Phase 4)

The API owns every identity, consent, credential, invitation, placement, session,
KYC asset and audit/outbox table. Client and Admin are product audiences; web
will consume the same authority in Phase 7. No Django endpoint, model table,
authentication service, proxy or compatibility dependency is involved.

## Implemented journey

1. An attributed operator reserves the first pending platform administrator, or
   an authorized administrator issues a scoped invitation. Registration freezes
   the exact placement returned by invitation acceptance.
2. The actual restricted session accepts both current legal documents and saves
   a versioned profile. The recipient-bound invitation proof establishes the
   invited email before registration; onboarding does not ask the user to verify
   that email again. Email cannot be overwritten by profile input.
3. KYC is optional: skip, submit a private image, replace it later, or remain in
   any informational review state. Submission/approval never grants authority or
   blocks activation. Phone is contact data, not a verified-phone assertion.
4. Enroll a real authenticator, verify its TOTP, acknowledge the exact one-time
   recovery bundle, and configure a matching six-digit Wallet PIN. A resumed
   credential session must prove TOTP again before protected actions.
5. Read the safe summary, echo its exact state version and explicitly confirm.
   One transaction activates the original pending placement and identity, bumps
   the security version, revokes setup sessions, records immutable completion,
   writes mandatory audit/outbox/mail resources, and issues the initial scoped
   business session. Members need no unrelated second approval.
6. The initial Client home/Admin workspace reads current selected authority.
   The first platform administrator can create Foundation → Branch → CBO → Group
   through authorized, idempotent API commands. Returning password/TOTP login,
   refresh rotation, session management and fresh-TOTP workspace switching are
   implemented as separate session commands.

## Ownership and migrations

| Revision | Owned change |
| --- | --- |
| 0004 | Profile and monotonic onboarding evidence revisions |
| 0005 | Encrypted TOTP factor, digest-only recovery codes, exact session proof |
| 0006 | Separate pepper-versioned Argon2id Wallet PIN credential/attempt budget |
| 0007 | Encrypted private KYC case/assets and immutable reviewer evidence |
| 0008 | Durable allowlisted security email notices |
| 0009 | Immutable exact original registration-placement binding; receipt owner key |
| 0010 | Immutable completion receipt and composite confirmation-session ownership |
| 0011 | Restricted activation recovery challenge and immutable business issuance lineage |

The explicit registry/ownership manifest contains 33 FastAPI-owned tables.
Fresh upgrade, deliberate downgrade/upgrade and metadata drift are tested on
owned disposable PostgreSQL. Downgrading past notices or recovery-session
support refuses incompatible retained evidence instead of deleting it silently.

For existing Phase 3 registrations, 0009 reconstructs a binding only from one
unambiguous immutable `invitation.accepted`/`invitation.placement_created` request
chain and the exact original owner/scope/role row. An original revoked placement
may be bound but remains ineligible. Missing/ambiguous chains remain unbound and
fail closed; do not select an equivalent replacement grant or edit immutable
receipts. An attributed operator remediation procedure for such ambiguous
historical test/development records is not implemented.

## Authoritative state and confirmation

`iam/onboarding/service.py` derives evidence from current legal IDs/consents,
verified contact, profile revision, exact original source/placement and visible
scope fields, factor/bundle acknowledgement, PIN revision and informational KYC
revision/status. Changes increment the locked per-user state version. Summary
and confirmation use the same consistent owner snapshots. KYC case reads hold
locks during confirmation, including concurrent reviewer changes.

Persisted TOTP configuration is one prerequisite. A separate recent proof must
match the actual user, audience, live session, identity security version, factor
revision and five-minute deadline. The server rechecks clocks after blocking
waits and mandatory effects. Final activation and PIN replacement use captured
proof fences after their intentional security-version change. Neither a frontend
flag nor a configured-factor boolean substitutes for current-session proof.

The bootstrap summary has a real platform grant and null organization/invitation;
member summaries identify membership separately from administrator assignment.
Summary/receipts never contain password/PIN values, seeds, recovery-code values,
private document URLs or bearers. Generic idempotency cannot replay credentials.

## Security and recovery

TOTP uses PyOTP/RFC 6238, six digits, 30-second counters and a ±1 counter window.
The highest accepted counter is consumed monotonically. Enrollment expires in
10 minutes; five wrong guesses incur a 60-second cooldown. Recovery codes are
high-entropy, digest-only, single-use and bundle-bound. Replacement invalidates
prior bundles/acknowledgement; verified seeds are never re-exported.

Authenticator confirmation creates the first recovery bundle exactly once and
returns its secret values for immediate acknowledgement. Opening or closing the
mobile recovery-code accordion only changes visibility and never calls the API.
If those one-time values become unavailable before acknowledgement, the user
explicitly requests a replacement; that operation invalidates the prior bundle.
The UI identifies this as replacement so the second issuance is not mistaken
for a second automatic generation.

PINs contain exactly six ASCII digits. Independent, versioned server peppers
HMAC-bind the PIN to its owner before supported Argon2id hashing. Five persistent
wrong guesses lock verification for 15 minutes. Change requires old PIN and fresh
TOTP; reset requires the actual owner's password and fresh TOTP. Replacement
bumps identity and acting-session versions, invalidating other sessions and old
proofs. HTTP reset attempts also have a persistent user/peer rate budget.

If activation committed but its response was lost, the client retains only its
original restricted bearer and confirmation key/version in SecureStore. Within
10 minutes, recovery requires that exact original confirmation proof/key and
owner password, then a new five-minute restricted challenge and a new accepted
TOTP counter. It consumes the challenge, revokes explicitly mapped lost business
sessions and issues one replacement in the same transaction. Immutable
`replacement_of` lineage chooses the prior issuance; timestamps do not. No raw
business bearer is retained server-side. Recovery purpose permits only the
specific TOTP proof/recovery workflow, not onboarding, business routes, PIN
replacement or long-lived recovery-code management.

The initial business bearer lasts 15 minutes. [Returning credentials+TOTP login](returning-login.md)
issues a separate current-authority session. Refresh rotation/reuse detection,
session management and workspace switching are separate session commands.
Lost-authenticator recovery uses the manual identity-proofing flow: verified
email code, encrypted photo-ID evidence, scoped Admin review, a one-time reset
proof, replacement TOTP enrollment, and acknowledgement of the replacement
recovery bundle. It never grants a business session. The bounded
completion-recovery route is separate and is not a returning-user login endpoint.

## Private KYC and notifications

KYC stays optional and informational: it never grants authority or blocks
onboarding activation. A submitted identity set requires a typed National ID
number with National ID evidence, or a passport number with passport evidence.
The accepted document sets are two labeled National ID images (front/back), one
two-page National ID PDF with explicit user confirmation, two side-labeled
one-page National ID PDFs, or one passport identity-page image/PDF. The
individual's KRA PIN and certificate are optional as a pair for either identity
route; neither is accepted, a partial pair is rejected, and a supplied PIN is
normalized and checked against the individual format before submission. No KRA
registry request is made by the API.

JPEG/PNG files are limited to 4 MiB and 16 million decoded pixels, decoded and
re-encoded with metadata removed. PDFs are limited to 10 MiB and 10 pages; strict
parsing rejects encrypted files and active/interactive content, and the configured
malware scanner must accept the source before persistence. Accepted PDFs are
retained byte-for-byte after validation and scanning to preserve evidence; they
are not rewritten or described as sanitized. All identity numbers and active
document bytes are encrypted at rest in PostgreSQL with subject/resource-bound
authenticated context. Replacing/removing evidence clears the superseded
ciphertext and increments the case revision while retaining safe historical
metadata. Up to three active document assets and 50 historical assets are
allowed. There are no public asset URLs or Sanity dataset asset copies.

The ASGI body guard limits KYC request bodies to 10 MiB and retains at most four
buffered private uploads per API worker while the endpoint processes them. This
four-request cap is process-local, not cluster-wide. Capacity planning must
budget at least 40 MiB of raw KYC payload per worker at the maximum request size,
plus body-join, multipart, scanner and decoder copies, multiplied by the worker
count. Chunked bodies and misleading content lengths are bounded before parsing.

Every private read checks the actual owner or current scoped `kyc.review`
permission; Group Leader has no KYC review permission. Reviewers cannot review
themselves. Download responses are audited and use no-store/nosniff/attachment
headers. Review writes cannot activate, suspend or grant privileges. Authorized
reviewers can read identity numbers only after current scope checks and an
audited sensitive-field access. A separate KRA review action requires the
reviewer to attest that the official KRA PIN Checker and the supplied certificate
were manually checked; its recorded source is fixed as `kra_pin_checker`.

Security changes and completion enqueue encrypted-recipient, allowlisted email
resources and reference-only audit/outbox events in their command transaction.
The existing fenced dispatcher retains retries/dead-letter behavior and separates
local delivery from SMTP provider acceptance. No inbox or final-delivery receipt
is claimed by this phase.

## Configuration and operational boundaries

Use persistent independent `PROOF_ENCRYPTION_KEY`, `PROOF_INTEGRITY_KEY`,
`PRIVATE_ASSET_ENCRYPTION_KEY`, `WALLET_PIN_PEPPERS` and
`WALLET_PIN_ACTIVE_PEPPER_VERSION`; see `.env.example`. Missing required action
configuration fails closed. Skipping optional KYC needs no asset key.

The proof encryption/integrity keys now protect long-lived MFA seeds/recovery
code digests as well as short-lived delivery proofs. Retain them until a tested
rewrap/regeneration procedure exists; draining queued emails is insufficient.
KYC currently has one asset key and no key-version resolver: changing it makes
retained active ciphertext unreadable. Retain that independent key until a tested
re-encryption migration is available. PIN verification supports retained pepper
versions; new/replaced hashes use the active version. Do not discard old peppers
while corresponding hashes remain.

Production legal content and SMTP configuration require approved operator inputs.
Tests use explicitly synthetic legal text, independent databases and local mail
sinks. Finance, communications, notifications inbox, general recovery and web
remain disabled/planned, with no legacy fallback. Executed verification and native
limitations are recorded in the local Phase 4 progress/evidence artifacts.
