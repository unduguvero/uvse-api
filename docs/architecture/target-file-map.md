# Independent UVSE target module map

**Status:** ownership and implementation roadmap. A listed module is planned unless its current source and tests demonstrate implementation. [ADR 001](decisions-independent-platform.md) supersedes the earlier Django handover/gateway blueprint.

## Phase 1 implemented locations

| Location | Responsibility | Boundary |
| --- | --- | --- |
| `api/health.py`, `api/platform.py`, `api/router.py`, `main.py` | health, planned-domain catalog and explicit composition | Phase 3 signup routes composed explicitly; no business issuance |
| `api/dependencies/actor.py`, `audience.py`, `authorize.py` | fail-closed trusted actor, business audience/purpose and permission boundaries | No installed operational identity/authorization provider |
| `domains/iam/contracts.py` | Client/Admin audience, separate session purpose, actor/scope/provider contracts | Restricted opaque continuation and live policy implemented; business login/refresh deferred |
| `domains/iam/onboarding/contracts.py` | canonical readiness, safe summary and exact-version confirmation validation | Pure policy; no persistence or activation |
| `infrastructure/database/` | independent SQLAlchemy metadata, session/ownership controls and foundation records | Only explicitly owned `uvse_` tables |
| `alembic/versions/0001_foundation.py` | audit, outbox and idempotency schema foundation | Requires verified upgrade/downgrade before deployment |
| `architecture.py`, `scaffolding.py`, `scripts/` | architecture checks and preview-first feature generation | No activation through scaffolding |

## Planned journey modules

```text
src/uvse_api/
  api/
    v1/client.py                  # business routes, Client audience
    v1/admin.py                   # business routes, Admin audience
    onboarding.py                # explicit restricted-purpose continuation
  domains/
    iam/
      identities/                # independent identifiers and account lifecycle
      credentials/               # password hash/validation/recovery
      authentication/            # credentials + verified TOTP challenges
      sessions/                  # audience/purpose, refresh families and revocation
      invitations/               # scope-safe issuance, resolve/accept/reissue/revoke
      onboarding/                # persistence/orchestration built around canonical contracts
      mfa/                       # protected TOTP enrollment, replay and recovery
      wallet_pin/                # standalone required PIN, hashing/lockout/change/recovery
      policies/                  # current action/resource authority
      grants/                    # separate privileged platform grants
    organizations/
      contracts.py               # public scopes/snapshots, roles and permissions
      models.py                  # hierarchy, memberships, admin assignments, executive history
      service.py                 # current scope, pending provision, revocation and appointments
    compliance/
      legal_documents/ consent/  # effective publication and immutable acceptance
      kyc/                       # private assets, metadata and informational review
      privacy/ retention/
    finance/                     # wallet/ledger operations deferred; no duplicate PIN writer
    audit/
      records/                   # scoped evidence inspection/export
    notifications/
      delivery/                  # async attempts, retry/deduplication/provider callbacks
      inbox/ templates/ preferences/
  integrations/
    email/                       # configurable provider and isolated local test sink
    private_storage/             # authorized private KYC assets
```

IAM owns the standalone mandatory PIN lifecycle in `iam.wallet_pin`, independently of deferred Finance transactions. Finance must use the IAM PIN contract rather than create another credential store or writer. IAM orchestrates onboarding through public contracts owned by Compliance, Organizations, Audit and Notifications. It does not import their repositories or manufacture successful downstream outcomes. The foundation outbox/idempotency storage is infrastructure; the domain owning a business command controls its transaction and payload policy.

## Activation and database rules

- All operational data belongs to the independent FastAPI database. No legacy URL map, Django table adapter, shared authentication keys, proxy or dual writer is part of this map.
- Mobile and web use the same Client/Admin business contract. Their historical transport/session facades require replacement; this backend increment alone does not perform it.
- Add migrations only for FastAPI-owned models imported deliberately into metadata. A catalog entry does not claim a table.
- Activate routes and workers explicitly after real authorization, ownership, contract, persistence, concurrency and failure tests pass.
- Notification outbox records contain references; workers render/deliver using authorized sources. Provider acceptance must not be reported as final delivery.
- Unavailable features stay unavailable. No fabricated finance/home responses or fallback calls.

Later roadmap domains include Finance transactions, Communications, Support and Analytics. Do not generate unrelated empty feature trees while implementing the required journeys. See [domain owners](domains.md), [planned catalog](planned-domains.json), [scaffolder](scaffolding.md) and [execution sequence](../migration/blueprint.md).

## Implemented Phase 3 paths

`api/journeys/{contracts,router,application,transport}.py`, `iam/invitations/`,
`iam/registration/models.py`, `iam/verification/`, flat `compliance/{contracts,models,service,publish_file}.py`,
`notifications/delivery/`, `integrations/email/` and `infrastructure/security/` now exist.
`0003_invitation_signup` registers eight additional owned tables. The planned tree
above remains a roadmap for later modules, not evidence of those implementations.
See [actual state/contracts](invitation-signup.md) and [operator procedures](../operations/invitation-signup.md).
