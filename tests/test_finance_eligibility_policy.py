"""PostgreSQL policy-version and scope contracts for optional finance requirements."""

from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from threading import Barrier
from uuid import UUID, uuid4

import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from uvse_api.domains.finance.policies.models import FinanceEligibilityPolicy
from uvse_api.domains.finance.policies.service import (
    create_eligibility_policy_draft,
    get_effective_eligibility_policy,
    publish_eligibility_policy,
)
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.organizations.contracts import OrganizationKind, OrganizationScope
from uvse_api.domains.organizations.models import Organization
from uvse_api.domains.organizations.service import SqlOrganizationAuthority


def _branch_scope(session: Session):
    foundation = Organization(kind="foundation", name="Eligibility Test Foundation")
    session.add(foundation)
    session.flush()
    branch = Organization(
        kind="branch",
        name="Eligibility Test Branch",
        parent_id=foundation.id,
        parent_kind="foundation",
    )
    session.add(branch)
    session.flush()
    return SqlOrganizationAuthority(session).scope(branch.id, lock=True)


def _create_policy_draft(
    session: Session,
    *,
    scope: OrganizationScope,
    actor_id: UUID,
    request_id: UUID,
    expected_version: int,
    kyc_required: bool,
    activation_fee_required: bool,
    grace_period_seconds: int,
    notice_effective_at: datetime | None,
) -> FinanceEligibilityPolicy:
    return create_eligibility_policy_draft(
        session,
        authority=SqlOrganizationAuthority(session),
        branch_scope=scope,
        expected_version=expected_version,
        kyc_required=kyc_required,
        activation_fee_required=activation_fee_required,
        grace_period_seconds=grace_period_seconds,
        notice_effective_at=notice_effective_at,
        actor_id=actor_id,
        request_id=request_id,
    )


def _publish_policy(
    session: Session,
    *,
    policy: FinanceEligibilityPolicy,
    actor_id: UUID,
    request_id: UUID,
) -> FinanceEligibilityPolicy:
    return publish_eligibility_policy(
        session,
        policy_id=policy.id,
        actor_id=actor_id,
        request_id=request_id,
    )


@pytest.mark.postgres
@pytest.mark.parametrize(
    ("kyc_required", "activation_fee_required"),
    [(False, False), (False, True), (True, False), (True, True)],
)
def test_eligibility_policy_is_branch_scoped_versioned_and_grace_effective(
    pg_engine,
    kyc_required: bool,
    activation_fee_required: bool,
) -> None:
    request_id = uuid4()
    with Session(pg_engine, expire_on_commit=False) as session, session.begin():
        scope = _branch_scope(session)
        assert scope is not None and scope.kind is OrganizationKind.BRANCH
        now = session.scalar(select(func.clock_timestamp()))
        assert now is not None
        actor = Identity(
            email=f"eligibility-policy-{uuid4().hex}@example.com",
            status="active",
            security_version=1,
            activated_at=now,
        )
        session.add(actor)
        session.flush()

        assert (
            get_effective_eligibility_policy(
                session, branch_organization_id=scope.organization_id, now=now
            )
            is None
        )
        notice_effective_at = (
            now + timedelta(hours=2) if (kyc_required or activation_fee_required) else None
        )
        draft = _create_policy_draft(
            session,
            scope=scope,
            actor_id=actor.id,
            request_id=request_id,
            expected_version=0,
            kyc_required=kyc_required,
            activation_fee_required=activation_fee_required,
            grace_period_seconds=3_600,
            notice_effective_at=notice_effective_at,
        )
        assert isinstance(draft, FinanceEligibilityPolicy)
        assert draft.version == 1 and draft.state == "draft"
        assert (
            get_effective_eligibility_policy(
                session, branch_organization_id=scope.organization_id, now=now
            )
            is None
        )

        published = _publish_policy(session, policy=draft, actor_id=actor.id, request_id=request_id)
        assert published.state == "published"
        assert published.created_audit_record_id is not None
        assert published.published_audit_record_id is not None
        assert published.kyc_required is kyc_required
        assert published.activation_fee_required is activation_fee_required
        with pytest.raises(ValueError, match="finance_eligibility_revision_conflict"):
            _create_policy_draft(
                session,
                scope=scope,
                actor_id=actor.id,
                request_id=request_id,
                expected_version=0,
                kyc_required=False,
                activation_fee_required=False,
                grace_period_seconds=0,
                notice_effective_at=None,
            )
        if notice_effective_at is None:
            assert published.effective_at is not None and published.published_at is not None
            assert published.effective_at >= published.published_at
        else:
            assert published.effective_at is not None
            assert published.effective_at == notice_effective_at + timedelta(seconds=3_600)
            assert (
                get_effective_eligibility_policy(
                    session,
                    branch_organization_id=scope.organization_id,
                    now=published.effective_at - timedelta(microseconds=1),
                )
                is None
            )
            current = get_effective_eligibility_policy(
                session,
                branch_organization_id=scope.organization_id,
                now=published.effective_at,
            )
            assert current is not None and current.id == published.id

        other_foundation = Organization(kind="foundation", name="Other Foundation")
        session.add(other_foundation)
        session.flush()
        other_branch = Organization(
            kind="branch",
            name="Other Branch",
            parent_id=other_foundation.id,
            parent_kind="foundation",
        )
        session.add(other_branch)
        session.flush()
        assert (
            get_effective_eligibility_policy(
                session,
                branch_organization_id=other_branch.id,
                now=published.effective_at or now,
            )
            is None
        )


@pytest.mark.postgres
def test_eligibility_policy_rejects_missing_notice_and_stale_branch_scope(pg_engine) -> None:
    request_id = uuid4()
    with Session(pg_engine, expire_on_commit=False) as session, session.begin():
        scope = _branch_scope(session)
        assert scope is not None
        now = session.scalar(select(func.clock_timestamp()))
        assert now is not None
        actor = Identity(
            email=f"eligibility-invalid-{uuid4().hex}@example.com",
            status="active",
            security_version=1,
            activated_at=now,
        )
        session.add(actor)
        session.flush()

        with pytest.raises(ValueError, match="finance_eligibility_notice_required"):
            _create_policy_draft(
                session,
                scope=scope,
                actor_id=actor.id,
                request_id=request_id,
                expected_version=0,
                kyc_required=True,
                activation_fee_required=False,
                grace_period_seconds=3_600,
                notice_effective_at=None,
            )

        branch = session.get(Organization, scope.organization_id)
        assert branch is not None
        branch.state = "inactive"
        session.flush()
        with pytest.raises(ValueError, match="finance_eligibility_scope_changed"):
            _create_policy_draft(
                session,
                scope=scope,
                actor_id=actor.id,
                request_id=request_id,
                expected_version=0,
                kyc_required=False,
                activation_fee_required=False,
                grace_period_seconds=0,
                notice_effective_at=None,
            )


@pytest.mark.postgres
def test_eligibility_policy_rejects_naive_or_negative_schedule_values(pg_engine) -> None:
    with Session(pg_engine, expire_on_commit=False) as session, session.begin():
        scope = _branch_scope(session)
        assert scope is not None
        now = session.scalar(select(func.clock_timestamp()))
        assert now is not None
        actor = Identity(
            email=f"eligibility-invalid-schedule-{uuid4().hex}@example.com",
            status="active",
            security_version=1,
            activated_at=now,
        )
        session.add(actor)
        session.flush()
        shared = {
            "session": session,
            "scope": scope,
            "expected_version": 0,
            "kyc_required": True,
            "activation_fee_required": False,
            "actor_id": actor.id,
            "request_id": uuid4(),
        }
        with pytest.raises(ValueError, match="finance_eligibility_schedule_invalid"):
            _create_policy_draft(
                **shared,
                grace_period_seconds=-1,
                notice_effective_at=datetime.now(),
            )
        with pytest.raises(ValueError, match="finance_eligibility_schedule_invalid"):
            _create_policy_draft(
                **shared,
                grace_period_seconds=3_600,
                notice_effective_at=datetime.now(UTC).replace(tzinfo=None),
            )


@pytest.mark.postgres
def test_eligibility_policy_rejects_a_past_notice_at_publication(pg_engine) -> None:
    request_id = uuid4()
    with Session(pg_engine, expire_on_commit=False) as session, session.begin():
        scope = _branch_scope(session)
        assert scope is not None
        now = session.scalar(select(func.clock_timestamp()))
        assert now is not None
        actor = Identity(
            email=f"eligibility-past-notice-{uuid4().hex}@example.com",
            status="active",
            security_version=1,
            activated_at=now,
        )
        session.add(actor)
        session.flush()
        draft = _create_policy_draft(
            session,
            scope=scope,
            actor_id=actor.id,
            request_id=request_id,
            expected_version=0,
            kyc_required=True,
            activation_fee_required=False,
            grace_period_seconds=3_600,
            notice_effective_at=now - timedelta(seconds=1),
        )
        with pytest.raises(ValueError, match="finance_eligibility_notice_not_future"):
            _publish_policy(
                session,
                policy=draft,
                actor_id=actor.id,
                request_id=request_id,
            )
        assert draft.state == "draft"


@pytest.mark.postgres
def test_concurrent_eligibility_drafts_cannot_publish_duplicate_versions(pg_engine) -> None:
    with Session(pg_engine) as session, session.begin():
        scope = _branch_scope(session)
        assert scope is not None
        now = session.scalar(select(func.clock_timestamp()))
        assert now is not None
        actor = Identity(
            email=f"eligibility-race-{uuid4().hex}@example.com",
            status="active",
            security_version=1,
            activated_at=now,
        )
        session.add(actor)
        session.flush()
        branch_id, actor_id = scope.organization_id, actor.id

    barrier = Barrier(2)

    def create_draft(request_id: UUID):
        with Session(pg_engine, expire_on_commit=False) as session, session.begin():
            scope = SqlOrganizationAuthority(session).scope(branch_id, lock=True)
            assert scope is not None
            barrier.wait()
            try:
                row = _create_policy_draft(
                    session,
                    scope=scope,
                    actor_id=actor_id,
                    request_id=request_id,
                    expected_version=0,
                    kyc_required=False,
                    activation_fee_required=False,
                    grace_period_seconds=0,
                    notice_effective_at=None,
                )
            except ValueError as error:
                return str(error)
            return row.version

    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(create_draft, (uuid4(), uuid4())))

    assert outcomes.count(1) == 1
    assert outcomes.count("finance_eligibility_revision_conflict") == 1
