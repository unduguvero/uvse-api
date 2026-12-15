"""Scoped sandbox investment discovery and immutable disclosure provenance."""

from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from time import monotonic, sleep
from uuid import UUID, uuid4

import pytest
from sqlalchemy import Engine, func, select, text, update
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session
from test_investment_disclosure_governance import _admin, _approval, _key, _path, _payload
from test_signup_http import Setup, _seed_contribution_client_member
from test_signup_http import setup as setup

from alembic import command
from uvse_api.api.journeys import application
from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.domains.finance.investments.models import (
    FinanceInvestmentOpportunity,
    FinanceInvestmentVersion,
    InvestmentScopeKind,
)
from uvse_api.domains.finance.policies.models import FinanceEligibilityPolicy
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.organizations.models import Membership, Organization

_CATALOGUE = "/api/v1/client/grow/investment-opportunities"


def _publish_governed(
    setup: Setup,
    *,
    sponsor_id: UUID,
    maker: dict[str, str],
    reviewer: dict[str, str],
    body: dict[str, object],
) -> dict[str, object]:
    path = _path(sponsor_id)
    proposal = setup.client.post(path, headers=_key(maker), json=body)
    assert proposal.status_code == 201, proposal.text
    draft = proposal.json()
    decision = setup.client.post(
        f"{path}/{draft['draft_id']}/approve", headers=_key(reviewer), json=_approval(draft)
    )
    assert decision.status_code == 200, decision.text
    return draft


def _opportunity(
    session: Session, number: int, scope_id: UUID, scope_kind: InvestmentScopeKind
) -> FinanceInvestmentOpportunity:
    row = FinanceInvestmentOpportunity(
        id=UUID(int=number), scope_organization_id=scope_id, scope_kind=scope_kind
    )
    session.add(row)
    session.flush()
    return row


def _review_digest(
    opportunity: FinanceInvestmentOpportunity, disclosure: FinanceInvestmentVersion
) -> str:
    epoch = datetime(1970, 1, 1, tzinfo=UTC)
    microsecond = timedelta(microseconds=1)
    fields = (
        "uvse-investment-review-v1",
        str(opportunity.scope_organization_id),
        opportunity.scope_kind,
        str(opportunity.id),
        str(disclosure.id),
        str(disclosure.version),
        str((disclosure.effective_at - epoch) // microsecond),
        str((disclosure.expires_at - epoch) // microsecond),
        disclosure.title,
        disclosure.sponsor_name,
        disclosure.provider_name,
        disclosure.provider_reference,
        disclosure.provider_authorization_reference,
        disclosure.disclosure_reference,
        disclosure.terms_sha256,
        disclosure.risk_sha256,
    )
    encoded = (field.encode("utf-8") for field in fields)
    payload = b"".join(str(len(field)).encode("ascii") + b":" + field for field in encoded)
    return f"h{sha256(payload).hexdigest()[:63]}"


def _reviewed_disclosure(
    session: Session,
    opportunity: FinanceInvestmentOpportunity,
    version_number: int,
    *,
    effective_at: datetime,
    expires_at: datetime,
    provider_scope_id: UUID | None = None,
    recorded_provider_reference: str = "synthetic-issuer",
) -> FinanceInvestmentVersion:
    version_id, approval_id, provider_id = uuid4(), uuid4(), uuid4()
    terms = "Synthetic terms for testing disclosure display."
    risk = "Synthetic risk disclosure. Funds may be lost."
    version = FinanceInvestmentVersion(
        id=version_id,
        opportunity_id=opportunity.id,
        version=version_number,
        title=f"Synthetic opportunity {opportunity.id.int} · Mfano",
        sponsor_name="Synthetic sponsor",
        provider_name="Synthetic issuer",
        provider_reference="synthetic-issuer",
        provider_authorization_reference="synthetic-provider-review-record",
        disclosure_reference="synthetic-disclosure-record",
        terms=terms,
        terms_sha256=sha256(terms.encode()).hexdigest(),
        risk_disclosure=risk,
        risk_sha256=sha256(risk.encode()).hexdigest(),
        effective_at=effective_at,
        expires_at=expires_at,
        approval_audit_id=approval_id,
        provider_audit_id=provider_id,
    )
    session.add_all(
        [
            AuditRecord(
                id=approval_id,
                actor_type="operator",
                actor_id=uuid4(),
                action="finance.investment.disclosure.approved",
                resource_type="finance_investment_opportunity_version",
                resource_id=version_id,
                scope_id=opportunity.scope_organization_id,
                request_id=uuid4(),
                outcome="success",
                occurred_at=effective_at - timedelta(hours=1),
                details={
                    "version": version_number,
                    "reason_code": "synthetic-disclosure-record",
                    "source_content_hash": _review_digest(opportunity, version),
                },
            ),
            AuditRecord(
                id=provider_id,
                actor_type="operator",
                actor_id=uuid4(),
                action="finance.investment.provider_authorization.recorded",
                resource_type="finance_investment_opportunity_version",
                resource_id=version_id,
                scope_id=provider_scope_id or opportunity.scope_organization_id,
                request_id=uuid4(),
                outcome="success",
                occurred_at=effective_at - timedelta(hours=1),
                details={
                    "version": version_number,
                    "source_system": recorded_provider_reference,
                    "reason_code": "synthetic-provider-review-record",
                },
            ),
        ]
    )
    session.flush()
    session.add(version)
    return version


@pytest.mark.postgres
def test_catalogue_starts_empty_with_client_auth_and_hosting_gate(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    headers, _, _ = _seed_contribution_client_member(
        setup, pg_engine, email="investment-empty@example.test"
    )
    assert setup.client.get(_CATALOGUE).status_code == 401
    assert setup.client.get(_CATALOGUE, headers=setup.admin_headers).status_code == 401
    response = setup.client.get(_CATALOGUE, headers=headers)
    assert response.status_code == 200, response.text
    assert response.headers["cache-control"] == "no-store"
    assert response.json() == {
        "items": [],
        "next_after": None,
        "member_financial_blockers": [],
        "investment_actions_enabled": False,
    }
    assert setup.client.post(_CATALOGUE, headers=headers, json={}).status_code == 405

    current = application.get_settings()
    for environment in ("local", "staging", "production"):
        hosted = current.model_copy(
            update={"environment": environment, "database_url": "postgresql+psycopg://db/uvse"}
        )
        with monkeypatch.context() as context:
            context.setattr(application, "get_settings", lambda: hosted)
            denied = setup.client.get(_CATALOGUE, headers=headers)
        assert denied.status_code == 503, denied.text
        assert denied.json()["error"]["code"] == "investment_catalogue_sandbox_unavailable"


@pytest.mark.postgres
def test_catalogue_scopes_disclosures_preserves_version_expiry_and_reports_member_blockers(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    headers, _, _ = _seed_contribution_client_member(
        setup, pg_engine, email="investment-scope@example.test"
    )
    now = datetime.now(UTC)
    past = now - timedelta(days=1)
    future = now + timedelta(days=1)
    with Session(pg_engine) as session, session.begin():
        sibling = Organization(
            kind="branch",
            name="Other sandbox Branch",
            parent_id=setup.foundation_id,
            parent_kind="foundation",
        )
        foreign = Organization(kind="foundation", name="Foreign sandbox Foundation")
        session.add_all((sibling, foreign))
        session.flush()
        foundation = _opportunity(session, 1, setup.foundation_id, "foundation")
        branch = _opportunity(session, 2, setup.branch_id, "branch")
        expired = _opportunity(session, 3, setup.branch_id, "branch")
        out_of_branch = _opportunity(session, 4, sibling.id, "branch")
        out_of_foundation = _opportunity(session, 5, foreign.id, "foundation")

        _reviewed_disclosure(session, foundation, 1, effective_at=past, expires_at=future)
        _reviewed_disclosure(
            session, foundation, 2, effective_at=future, expires_at=future + timedelta(days=1)
        )
        _reviewed_disclosure(session, branch, 1, effective_at=past, expires_at=future)
        _reviewed_disclosure(session, branch, 2, effective_at=past, expires_at=future)
        _reviewed_disclosure(session, expired, 1, effective_at=past, expires_at=future)
        _reviewed_disclosure(session, expired, 2, effective_at=past, expires_at=now)
        _reviewed_disclosure(session, out_of_branch, 1, effective_at=past, expires_at=future)
        _reviewed_disclosure(session, out_of_foundation, 1, effective_at=past, expires_at=future)
        foundation_opportunity_id = foundation.id
        branch_opportunity_id = branch.id
        sibling_id = sibling.id

        administrator = session.execute(
            select(Identity.id).where(Identity.email == "admin@example.com")
        ).scalar_one()
        policy_id = uuid4()
        created, published = uuid4(), uuid4()
        session.add_all(
            AuditRecord(
                id=audit_id,
                actor_type="user",
                actor_id=administrator,
                action=action,
                resource_type="finance_eligibility_policy",
                resource_id=policy_id,
                scope_id=setup.branch_id,
                request_id=uuid4(),
                outcome="success",
                details={},
            )
            for audit_id, action in (
                (created, "finance.eligibility_policy.draft.created"),
                (published, "finance.eligibility_policy.published"),
            )
        )
        session.flush()
        session.add(
            FinanceEligibilityPolicy(
                id=policy_id,
                branch_organization_id=setup.branch_id,
                version=1,
                state="published",
                kyc_required=True,
                grace_period_seconds=0,
                notice_effective_at=past,
                effective_at=past,
                published_at=past - timedelta(days=1),
                created_by=administrator,
                created_audit_record_id=created,
                published_audit_record_id=published,
            )
        )

    hidden = setup.client.get(_CATALOGUE, headers=headers)
    assert hidden.status_code == 200 and hidden.json()["items"] == [], hidden.text

    published: list[dict[str, object]] = []
    for scope_id, kind, opportunity_id in (
        (setup.foundation_id, "foundation", foundation_opportunity_id),
        (setup.branch_id, "branch", branch_opportunity_id),
        (sibling_id, "branch", UUID(int=4)),
    ):
        approved = _publish_governed(
            setup,
            sponsor_id=scope_id,
            maker=_admin(pg_engine, scope_id, kind),
            reviewer=_admin(pg_engine, scope_id, kind),
            body=_payload()
            | {
                "opportunity_id": str(opportunity_id),
                "expected_version": 1 if scope_id == sibling_id else 2,
                "provider_name": "Synthetic issuer",
            },
        )
        published.append(approved)

    with Session(pg_engine) as session, session.begin():
        _reviewed_disclosure(
            session,
            session.get_one(FinanceInvestmentOpportunity, branch_opportunity_id),
            4,
            effective_at=past,
            expires_at=now,
        )
    expected_versions = tuple(item["draft_id"] for item in published[:2])
    local_sandbox = application.get_settings().model_copy(
        update={
            "environment": "staging",
            "database_url": "postgresql+psycopg://postgres:5432/uvse_finance_sandbox",
        }
    )
    monkeypatch.setattr(application, "get_settings", lambda: local_sandbox)
    first_page = setup.client.get(_CATALOGUE, params={"limit": 1}, headers=headers)
    assert first_page.status_code == 200, first_page.text
    first_data = first_page.json()
    assert first_data["member_financial_blockers"] == ["kyc"]
    assert first_data["investment_actions_enabled"] is False
    assert first_data["next_after"] == first_data["items"][0]["opportunity_id"]
    second_page = setup.client.get(
        _CATALOGUE, params={"limit": 1, "after": first_data["next_after"]}, headers=headers
    )
    assert second_page.status_code == 200, second_page.text
    second_data = second_page.json()
    assert second_data["next_after"] is None
    assert second_data["member_financial_blockers"] == ["kyc"]
    assert second_data["investment_actions_enabled"] is False
    items = first_data["items"] + second_data["items"]
    assert [item["scope_kind"] for item in items] == ["foundation", "branch"]
    assert tuple(item["version_id"] for item in items) == expected_versions
    for item in items:
        assert item["provider_name"] == "Synthetic issuer"
        assert item["risk_sha256"] == sha256(item["risk_disclosure"].encode()).hexdigest()
        assert item["terms_sha256"] == sha256(item["terms"].encode()).hexdigest()
        assert {
            "provider_reference",
            "provider_authorization_reference",
            "disclosure_reference",
            "approval_audit_id",
            "provider_audit_id",
        }.isdisjoint(item)


@pytest.mark.postgres
def test_catalogue_checks_expiry_after_waiting_for_member_scope_lock(
    setup: Setup, pg_engine: Engine
) -> None:
    headers, _, membership_id = _seed_contribution_client_member(
        setup, pg_engine, email="investment-expiry-lock@example.test"
    )
    maker = _admin(pg_engine, setup.branch_id, "branch")
    reviewer = _admin(pg_engine, setup.branch_id, "branch")
    original = _publish_governed(
        setup, sponsor_id=setup.branch_id, maker=maker, reviewer=reviewer, body=_payload()
    )
    visible = setup.client.get(_CATALOGUE, headers=headers)
    assert [row["version_id"] for row in visible.json()["items"]] == [original["draft_id"]]

    with ThreadPoolExecutor(max_workers=1) as executor:
        with Session(pg_engine) as blocker, blocker.begin():
            assert blocker.get(Membership, membership_id, with_for_update=True) is not None
            blocker_pid = blocker.execute(select(func.pg_backend_pid())).scalar_one()
            pending = executor.submit(setup.client.get, _CATALOGUE, headers=headers)
            with pg_engine.connect().execution_options(isolation_level="AUTOCOMMIT") as observer:
                deadline = monotonic() + 30
                while not observer.scalar(
                    text(
                        "SELECT EXISTS (SELECT 1 FROM pg_stat_activity "
                        "WHERE datname = current_database() "
                        "AND :blocker = ANY(pg_blocking_pids(pid)))"
                    ),
                    {"blocker": blocker_pid},
                ):
                    assert not pending.done() and monotonic() < deadline, "scope wait not observed"
                    sleep(0.02)
                # Publish after the read has entered its membership lock wait.
                effective_at = observer.scalar(select(func.clock_timestamp()))
                assert isinstance(effective_at, datetime)
                expiry = effective_at + timedelta(seconds=10)
                _publish_governed(
                    setup,
                    sponsor_id=setup.branch_id,
                    maker=maker,
                    reviewer=reviewer,
                    body=_payload()
                    | {
                        "opportunity_id": original["opportunity_id"],
                        "expected_version": 1,
                        "expires_at": expiry.isoformat(),
                    },
                )
                while observer.scalar(select(func.clock_timestamp() < expiry)):
                    assert monotonic() < deadline
                    sleep(0.02)
        response = pending.result(timeout=30)
    assert response.status_code == 200, response.text
    assert response.json()["items"] == []


@pytest.mark.postgres
def test_investment_disclosure_requires_bound_review_evidence_and_retains_history(
    setup: Setup, pg_engine: Engine
) -> None:
    from conftest import migration_config

    now = datetime.now(UTC)
    later = now + timedelta(days=1)
    with Session(pg_engine) as session, session.begin():
        opportunity = _opportunity(session, 1, setup.branch_id, "branch")
        other_opportunity = _opportunity(session, 2, setup.branch_id, "branch")
        with pytest.raises(DBAPIError, match="Investment disclosure requires matching review"):
            with session.begin_nested():
                _reviewed_disclosure(
                    session,
                    opportunity,
                    1,
                    effective_at=now,
                    expires_at=later,
                    provider_scope_id=setup.foundation_id,
                )
                session.flush()
        with pytest.raises(DBAPIError, match="Investment disclosure requires matching review"):
            with session.begin_nested():
                _reviewed_disclosure(
                    session,
                    opportunity,
                    1,
                    effective_at=now,
                    expires_at=later,
                    recorded_provider_reference="different-synthetic-issuer",
                )
                session.flush()
        with pytest.raises(DBAPIError, match="disclosure_hashes"):
            with session.begin_nested():
                tampered = _reviewed_disclosure(
                    session, opportunity, 1, effective_at=now, expires_at=later
                )
                tampered.risk_disclosure = "Synthetic risk text changed without matching digest."
                session.flush()
        with pytest.raises(DBAPIError, match="Investment disclosure requires matching review"):
            with session.begin_nested():
                substituted = _reviewed_disclosure(
                    session, opportunity, 1, effective_at=now, expires_at=later
                )
                substituted.terms = "Synthetic terms different from the reviewed terms."
                substituted.terms_sha256 = sha256(substituted.terms.encode()).hexdigest()
                session.flush()
        for field, replacement in (
            ("title", "Different title"),
            ("sponsor_name", "Different sponsor"),
            ("provider_name", "Different issuer"),
            ("effective_at", now + timedelta(hours=1)),
            ("expires_at", later + timedelta(hours=1)),
            ("opportunity_id", other_opportunity.id),
        ):
            with pytest.raises(DBAPIError, match="Investment disclosure requires matching review"):
                with session.begin_nested():
                    modified = _reviewed_disclosure(
                        session, opportunity, 1, effective_at=now, expires_at=later
                    )
                    setattr(modified, field, replacement)
                    session.flush()
        reviewed = _reviewed_disclosure(session, opportunity, 1, effective_at=now, expires_at=later)
        session.flush()
        reviewed_id = reviewed.id
        with pytest.raises(DBAPIError, match="Investment catalogue history is immutable"):
            with session.begin_nested():
                session.execute(
                    update(FinanceInvestmentVersion)
                    .where(FinanceInvestmentVersion.id == reviewed_id)
                    .values(title="Unreviewed replacement")
                )
        with pytest.raises(DBAPIError, match="Investment catalogue history is immutable"):
            with session.begin_nested():
                session.execute(
                    update(FinanceInvestmentOpportunity)
                    .where(FinanceInvestmentOpportunity.id == opportunity.id)
                    .values(scope_organization_id=setup.foundation_id, scope_kind="foundation")
                )
        with pytest.raises(DBAPIError, match="Investment catalogue history is immutable"):
            with session.begin_nested():
                session.execute(text("TRUNCATE TABLE uvse_finance_investment_version"))

    with pytest.raises(RuntimeError, match="Investment catalogue history must be retained"):
        with pg_engine.begin() as connection:
            config = migration_config()
            config.attributes["connection"] = connection
            command.downgrade(config, "0100_finance_fixed_deposit")
    with Session(pg_engine) as session:
        assert session.get(FinanceInvestmentVersion, reviewed_id) is not None
