"""Versioned lending policy persistence stays fail-closed without approved terms."""

from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from threading import Barrier
from uuid import UUID, uuid4

import pytest
from conftest import migration_config, migration_head
from sqlalchemy import Engine, func, inspect, select
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from alembic import command
from uvse_api.domains.audit.records.service import append_audit
from uvse_api.domains.finance.lending.guarantees import offer_loan_guarantee
from uvse_api.domains.finance.lending.models import (
    FinanceLoan,
    FinanceLoanApplication,
    FinanceLoanProductPolicy,
)
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.organizations.models import Membership, Organization
from uvse_api.domains.organizations.service import SqlOrganizationAuthority


def _loan_scope(session: Session) -> tuple[Organization, Organization, Organization]:
    foundation = Organization(kind="foundation", name=f"Loan Foundation {uuid4()}")
    session.add(foundation)
    session.flush()
    branch = Organization(
        kind="branch",
        name=f"Loan Branch {uuid4()}",
        parent_id=foundation.id,
        parent_kind="foundation",
    )
    session.add(branch)
    session.flush()
    cbo = Organization(
        kind="cbo",
        name=f"Loan CBO {uuid4()}",
        parent_id=branch.id,
        parent_kind="branch",
    )
    session.add(cbo)
    session.flush()
    return foundation, branch, cbo


def _enabled_synthetic_policy(
    session: Session,
    *,
    foundation: Organization,
    branch: Organization,
    cbo: Organization,
) -> tuple[FinanceLoanProductPolicy, UUID]:
    audit = append_audit(
        session,
        actor_type="system",
        action="finance.loan.synthetic_test_policy",
        resource_type="finance_loan_product_policy",
        request_id=uuid4(),
        outcome="success",
    )
    policy = FinanceLoanProductPolicy(
        cbo_organization_id=cbo.id,
        cbo_organization_kind="cbo",
        branch_organization_id=branch.id,
        branch_organization_kind="branch",
        foundation_organization_id=foundation.id,
        foundation_organization_kind="foundation",
        product_code="synthetic-member-loan",
        rationale="Synthetic test-only terms; never a production product.",
        version=1,
        state="published",
        interest_enabled=False,
        interest_rate_basis_points=0,
        tenor_days=30,
        repayment_frequency="synthetic-monthly",
        product_limit_minor=100_000,
        affordability_policy_reference="synthetic-affordability",
        collateral_policy_reference="synthetic-collateral",
        penalty_policy_reference="synthetic-penalty",
        grace_period_days=0,
        approval_policy_reference="synthetic-approval",
        provider_custody_approval_reference="synthetic-custody",
        compliance_approval_reference="synthetic-compliance",
        operational_readiness_reference="synthetic-operations",
        governance_approval_reference="synthetic-governance",
        terms_digest="c" * 64,
        is_enabled=True,
        created_audit_record_id=audit.id,
        published_audit_record_id=audit.id,
        published_at=datetime.now(UTC),
    )
    session.add(policy)
    session.flush()
    return policy, audit.id


def _loan_member(session: Session, *, cbo_id: UUID) -> tuple[Identity, Membership]:
    now = session.scalar(select(func.clock_timestamp()))
    assert now is not None
    identity = Identity(
        email=f"{uuid4()}@example.test",
        status="active",
        security_version=1,
        activated_at=now,
    )
    session.add(identity)
    session.flush()
    membership = Membership(
        user_id=identity.id,
        cbo_id=cbo_id,
        cbo_kind="cbo",
        group_id=None,
        group_parent_id=None,
        state="active",
        starts_at=now,
    )
    session.add(membership)
    session.flush()
    return identity, membership


def _loan_application(
    *,
    policy: FinanceLoanProductPolicy,
    audit_id: UUID,
    identity: Identity,
    membership: Membership,
    state: str = "draft",
) -> FinanceLoanApplication:
    return FinanceLoanApplication(
        borrower_identity_id=identity.id,
        membership_id=membership.id,
        cbo_organization_id=policy.cbo_organization_id,
        cbo_organization_kind="cbo",
        branch_organization_id=policy.branch_organization_id,
        branch_organization_kind="branch",
        foundation_organization_id=policy.foundation_organization_id,
        foundation_organization_kind="foundation",
        loan_product_policy_id=policy.id,
        product_code=policy.product_code,
        product_policy_version=policy.version,
        requested_principal_minor=50_000,
        product_limit_minor=policy.product_limit_minor or 0,
        collateral_multiple=policy.collateral_multiple,
        four_x_approved=policy.four_x_approved,
        same_branch_guarantor_allowed=policy.same_branch_guarantor_allowed,
        currency="KES",
        terms_digest=policy.terms_digest or "",
        state=state,
        created_audit_record_id=audit_id,
    )


@pytest.mark.postgres
def test_lending_product_policy_has_no_production_seed(pg_engine: Engine) -> None:
    with Session(pg_engine) as session:
        assert session.scalar(select(func.count()).select_from(FinanceLoanProductPolicy)) == 0


@pytest.mark.postgres
def test_lending_policy_defaults_disabled_and_requires_complete_approved_terms(
    pg_engine: Engine,
) -> None:
    with Session(pg_engine) as session, session.begin():
        foundation, branch, cbo = _loan_scope(session)
        audit = append_audit(
            session,
            actor_type="system",
            action="finance.loan.policy.test_created",
            resource_type="finance_loan_product_policy",
            request_id=uuid4(),
            outcome="success",
        )
        policy = FinanceLoanProductPolicy(
            cbo_organization_id=cbo.id,
            cbo_organization_kind="cbo",
            branch_organization_id=branch.id,
            branch_organization_kind="branch",
            foundation_organization_id=foundation.id,
            foundation_organization_kind="foundation",
            product_code="synthetic-test-product",
            rationale="Synthetic test-only product policy.",
            version=1,
            state="draft",
            created_audit_record_id=audit.id,
        )
        session.add(policy)
        session.flush()
        session.refresh(policy)

        assert policy.collateral_multiple == 3
        assert policy.four_x_approved is False
        assert policy.same_branch_guarantor_allowed is False
        assert policy.is_enabled is False
        assert policy.interest_enabled is None
        assert policy.tenor_days is None

        with pytest.raises(DBAPIError):
            with session.begin_nested():
                policy.is_enabled = True
                session.flush()

        policy.is_enabled = False
        policy.state = "published"
        policy.published_audit_record_id = audit.id
        policy.published_at = datetime.now(UTC)
        policy.interest_enabled = False
        policy.interest_rate_basis_points = 0
        policy.tenor_days = 30
        policy.repayment_frequency = "synthetic-monthly"
        policy.product_limit_minor = 100_000
        policy.affordability_policy_reference = "synthetic-affordability"
        policy.collateral_policy_reference = "synthetic-collateral"
        policy.penalty_policy_reference = "synthetic-penalty"
        policy.grace_period_days = 0
        policy.approval_policy_reference = "synthetic-approval"
        policy.provider_custody_approval_reference = "synthetic-custody"
        policy.compliance_approval_reference = "synthetic-compliance"
        policy.operational_readiness_reference = "synthetic-operations"
        policy.governance_approval_reference = "synthetic-governance"
        policy.terms_digest = "a" * 64
        policy.is_enabled = True
        session.flush()

        assert policy.state == "published"
        assert policy.is_enabled is True

        with pytest.raises(DBAPIError):
            with session.begin_nested():
                policy.tenor_days = 31
                session.flush()
        policy.is_enabled = False
        session.flush()
        assert policy.is_enabled is False


@pytest.mark.postgres
def test_four_x_lending_policy_requires_explicit_approval(pg_engine: Engine) -> None:
    with Session(pg_engine) as session, session.begin():
        foundation, branch, cbo = _loan_scope(session)
        audit = append_audit(
            session,
            actor_type="system",
            action="finance.loan.policy.test_created",
            resource_type="finance_loan_product_policy",
            request_id=uuid4(),
            outcome="success",
        )
        policy = FinanceLoanProductPolicy(
            cbo_organization_id=cbo.id,
            cbo_organization_kind="cbo",
            branch_organization_id=branch.id,
            branch_organization_kind="branch",
            foundation_organization_id=foundation.id,
            foundation_organization_kind="foundation",
            product_code="synthetic-four-x-product",
            rationale="Synthetic test-only four-x product policy.",
            version=1,
            state="draft",
            collateral_multiple=4,
            four_x_approved=False,
            created_audit_record_id=audit.id,
        )
        session.add(policy)
        session.flush()

        policy.interest_enabled = False
        policy.interest_rate_basis_points = 0
        policy.tenor_days = 30
        policy.repayment_frequency = "synthetic-monthly"
        policy.product_limit_minor = 100_000
        policy.affordability_policy_reference = "synthetic-affordability"
        policy.collateral_policy_reference = "synthetic-collateral"
        policy.penalty_policy_reference = "synthetic-penalty"
        policy.grace_period_days = 0
        policy.approval_policy_reference = "synthetic-approval"
        policy.provider_custody_approval_reference = "synthetic-custody"
        policy.compliance_approval_reference = "synthetic-compliance"
        policy.operational_readiness_reference = "synthetic-operations"
        policy.governance_approval_reference = "synthetic-governance"
        policy.terms_digest = "b" * 64
        session.flush()

        with pytest.raises(DBAPIError):
            with session.begin_nested():
                policy.state = "published"
                policy.published_audit_record_id = audit.id
                policy.published_at = datetime.now(UTC)
                policy.is_enabled = True
                session.flush()

        assert policy.state == "draft"
        policy.four_x_approved = True
        policy.state = "published"
        policy.published_audit_record_id = audit.id
        policy.published_at = datetime.now(UTC)
        session.flush()
        policy.is_enabled = True
        session.flush()
        assert policy.collateral_multiple == 4
        assert policy.is_enabled is True


@pytest.mark.postgres
def test_lending_policy_migration_refuses_to_discard_policy_history(pg_engine: Engine) -> None:
    with Session(pg_engine) as session, session.begin():
        foundation, branch, cbo = _loan_scope(session)
        audit = append_audit(
            session,
            actor_type="system",
            action="finance.loan.policy.test_created",
            resource_type="finance_loan_product_policy",
            request_id=uuid4(),
            outcome="success",
        )
        session.add(
            FinanceLoanProductPolicy(
                cbo_organization_id=cbo.id,
                cbo_organization_kind="cbo",
                branch_organization_id=branch.id,
                branch_organization_kind="branch",
                foundation_organization_id=foundation.id,
                foundation_organization_kind="foundation",
                product_code="synthetic-retention-product",
                rationale="Synthetic test-only retention policy.",
                version=1,
                state="draft",
                created_audit_record_id=audit.id,
            )
        )

    config = migration_config()
    with pg_engine.begin() as connection:
        config.attributes["connection"] = connection
        with pytest.raises(DBAPIError):
            command.downgrade(config, "0084_share_capital_purchase")

    assert "uvse_finance_loan_product_policy" in inspect(pg_engine).get_table_names()


@pytest.mark.postgres
def test_application_requires_exact_enabled_product_and_immutable_terms(
    pg_engine: Engine,
) -> None:
    with Session(pg_engine) as session, session.begin():
        foundation, branch, cbo = _loan_scope(session)
        policy, audit_id = _enabled_synthetic_policy(
            session,
            foundation=foundation,
            branch=branch,
            cbo=cbo,
        )
        identity, membership = _loan_member(session, cbo_id=cbo.id)
        policy.is_enabled = False
        session.flush()

        with pytest.raises(DBAPIError):
            with session.begin_nested():
                session.add(
                    _loan_application(
                        policy=policy,
                        audit_id=audit_id,
                        identity=identity,
                        membership=membership,
                    )
                )
                session.flush()

        policy.is_enabled = True
        session.flush()
        application = _loan_application(
            policy=policy,
            audit_id=audit_id,
            identity=identity,
            membership=membership,
        )
        session.add(application)
        session.flush()
        assert application.state == "draft"
        assert application.terms_digest == policy.terms_digest
        assert application.product_policy_version == policy.version

        with pytest.raises(DBAPIError):
            with session.begin_nested():
                application.requested_principal_minor = 60_000
                session.flush()


@pytest.mark.postgres
def test_one_active_loan_per_borrower_is_database_enforced(pg_engine: Engine) -> None:
    with Session(pg_engine) as session, session.begin():
        foundation, branch, cbo = _loan_scope(session)
        policy, audit_id = _enabled_synthetic_policy(
            session,
            foundation=foundation,
            branch=branch,
            cbo=cbo,
        )
        identity, membership = _loan_member(session, cbo_id=cbo.id)
        applications = [
            _loan_application(
                policy=policy,
                audit_id=audit_id,
                identity=identity,
                membership=membership,
            )
            for _ in range(2)
        ]
        session.add_all(applications)
        session.flush()
        loans = []
        for application in applications:
            application.state = "approved"
            loan = FinanceLoan(
                loan_application_id=application.id,
                borrower_identity_id=identity.id,
                membership_id=membership.id,
                cbo_organization_id=cbo.id,
                branch_organization_id=branch.id,
                foundation_organization_id=foundation.id,
                loan_product_policy_id=policy.id,
                product_policy_version=policy.version,
                terms_digest=policy.terms_digest or "",
                principal_minor=application.requested_principal_minor,
                currency="KES",
                state="approved",
                created_audit_record_id=audit_id,
            )
            loans.append(loan)
        session.flush()
        session.add(loans[0])
        session.flush()

        with pytest.raises(DBAPIError):
            with session.begin_nested():
                session.add(loans[1])
                session.flush()

        loans[0].state = "closed"
        loans[0].closed_at = datetime.now(UTC)
        session.flush()
        session.add(loans[1])
        session.flush()


@pytest.mark.postgres
def test_concurrent_loan_approval_cannot_create_two_active_loans(pg_engine: Engine) -> None:
    with Session(pg_engine) as session, session.begin():
        foundation, branch, cbo = _loan_scope(session)
        policy, audit_id = _enabled_synthetic_policy(
            session,
            foundation=foundation,
            branch=branch,
            cbo=cbo,
        )
        identity, membership = _loan_member(session, cbo_id=cbo.id)
        applications = [
            _loan_application(
                policy=policy,
                audit_id=audit_id,
                identity=identity,
                membership=membership,
            )
            for _ in range(2)
        ]
        session.add_all(applications)
        session.flush()
        for application in applications:
            application.state = "approved"
        session.flush()
        loan_values = [
            {
                "loan_application_id": application.id,
                "borrower_identity_id": identity.id,
                "membership_id": membership.id,
                "cbo_organization_id": cbo.id,
                "branch_organization_id": branch.id,
                "foundation_organization_id": foundation.id,
                "loan_product_policy_id": policy.id,
                "product_policy_version": policy.version,
                "terms_digest": policy.terms_digest or "",
                "principal_minor": application.requested_principal_minor,
                "currency": "KES",
                "state": "approved",
                "created_audit_record_id": audit_id,
            }
            for application in applications
        ]

    start = Barrier(2)

    def approve(values: dict[str, object]) -> str:
        try:
            with Session(pg_engine) as session, session.begin():
                start.wait(timeout=10)
                session.add(FinanceLoan(**values))
                session.flush()
            return "created"
        except DBAPIError:
            return "conflict"

    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(approve, loan_values))

    assert sorted(outcomes) == ["conflict", "created"]
    with Session(pg_engine) as session:
        assert (
            session.scalar(
                select(func.count())
                .select_from(FinanceLoan)
                .where(
                    FinanceLoan.borrower_identity_id == loan_values[0]["borrower_identity_id"],
                    FinanceLoan.state == "approved",
                )
            )
            == 1
        )


@pytest.mark.postgres
def test_loan_application_migration_refuses_to_discard_history(pg_engine: Engine) -> None:
    with Session(pg_engine) as session, session.begin():
        foundation, branch, cbo = _loan_scope(session)
        policy, audit_id = _enabled_synthetic_policy(
            session,
            foundation=foundation,
            branch=branch,
            cbo=cbo,
        )
        identity, membership = _loan_member(session, cbo_id=cbo.id)
        session.add(
            _loan_application(
                policy=policy,
                audit_id=audit_id,
                identity=identity,
                membership=membership,
            )
        )

    config = migration_config()
    with pg_engine.begin() as connection:
        config.attributes["connection"] = connection
        with pytest.raises(DBAPIError):
            command.downgrade(config, "0085_lending_product_policy")

    tables = set(inspect(pg_engine).get_table_names())
    assert "uvse_finance_loan_application" in tables
    assert "uvse_finance_loan" in tables


@pytest.mark.postgres
def test_empty_loan_application_migration_downgrades_and_reupgrades(pg_engine: Engine) -> None:
    with pg_engine.begin() as connection:
        config = migration_config()
        config.attributes["connection"] = connection
        command.downgrade(config, "0085_lending_product_policy")
        tables = set(inspect(connection).get_table_names())
        assert "uvse_finance_loan_application" not in tables
        assert "uvse_finance_loan" not in tables

        command.upgrade(config, "head")
        command.check(config)

    with pg_engine.connect() as connection:
        assert (
            connection.exec_driver_sql("SELECT version_num FROM alembic_version").scalar_one()
            == migration_head()
        )


@pytest.mark.postgres
def test_guarantee_offer_binds_exact_application_amount_scope_and_seven_day_disclosure(
    pg_engine: Engine,
) -> None:
    with Session(pg_engine) as session, session.begin():
        foundation, branch, cbo = _loan_scope(session)
        policy, audit_id = _enabled_synthetic_policy(
            session, foundation=foundation, branch=branch, cbo=cbo
        )
        borrower, membership = _loan_member(session, cbo_id=cbo.id)
        guarantor, guarantor_membership = _loan_member(session, cbo_id=cbo.id)
        _, _, other_cbo = _loan_scope(session)
        other, other_membership = _loan_member(session, cbo_id=other_cbo.id)
        draft = _loan_application(
            policy=policy, audit_id=audit_id, identity=borrower, membership=membership
        )
        session.add(draft)
        session.flush()
        now = session.scalar(select(func.clock_timestamp()))
        assert now is not None
        authority = SqlOrganizationAuthority(session)
        owner = authority.membership(membership.id, borrower.id, now=now)
        assert owner is not None

        def offer(target: Identity, selected: Membership, amount: int):
            return offer_loan_guarantee(
                session,
                authority=authority,
                application_id=draft.id,
                borrower=owner,
                guarantor_id=target.id,
                guarantor_membership_id=selected.id,
                maximum_liability_minor=amount,
                now=now,
                request_id=uuid4(),
            )

        with pytest.raises(ValueError, match="finance_loan_guarantor_scope_denied"):
            offer(other, other_membership, 20_000)
        with pytest.raises(ValueError, match="finance_loan_guarantee_amount_invalid"):
            offer(guarantor, guarantor_membership, 50_001)
        with pytest.raises(ValueError, match="finance_loan_guarantor_scope_denied"):
            offer(borrower, membership, 20_000)

        row = offer(guarantor, guarantor_membership, 20_000)
        assert row.state == "offered"
        assert row.application_id == draft.id and row.terms_digest == draft.terms_digest
        assert row.maximum_liability_minor == 20_000 and row.guarantor_identity_id == guarantor.id
        assert row.expires_at - row.offered_at == timedelta(days=7)
        assert len(row.disclosure_digest) == 64 and row.offer_audit_record_id is not None
        with pytest.raises(ValueError, match="finance_loan_guarantee_offer_exists"):
            offer(guarantor, guarantor_membership, 20_000)
        assert session.scalar(select(func.count()).select_from(FinanceLoan)) == 0


@pytest.mark.postgres
def test_guarantee_consent_requires_the_invited_membership_and_exact_unexpired_disclosure(
    pg_engine: Engine,
) -> None:
    from uvse_api.domains.finance.lending.guarantees import (
        decide_loan_guarantee_offer,
        withdraw_loan_guarantee_consent,
    )

    with Session(pg_engine) as session, session.begin():
        foundation, branch, cbo = _loan_scope(session)
        policy, audit_id = _enabled_synthetic_policy(
            session, foundation=foundation, branch=branch, cbo=cbo
        )
        borrower, borrower_membership = _loan_member(session, cbo_id=cbo.id)
        guarantor, guarantor_membership = _loan_member(session, cbo_id=cbo.id)
        another, another_membership = _loan_member(session, cbo_id=cbo.id)
        draft = _loan_application(
            policy=policy,
            audit_id=audit_id,
            identity=borrower,
            membership=borrower_membership,
        )
        session.add(draft)
        session.flush()
        now = session.scalar(select(func.clock_timestamp()))
        assert now is not None
        authority = SqlOrganizationAuthority(session)
        owner = authority.membership(borrower_membership.id, borrower.id, now=now)
        target = authority.membership(guarantor_membership.id, guarantor.id, now=now)
        outsider = authority.membership(another_membership.id, another.id, now=now)
        assert owner is not None and target is not None and outsider is not None
        offer = offer_loan_guarantee(
            session,
            authority=authority,
            application_id=draft.id,
            borrower=owner,
            guarantor_id=target.user_id,
            guarantor_membership_id=target.id,
            maximum_liability_minor=20_000,
            now=now,
            request_id=uuid4(),
        )

        with pytest.raises(ValueError, match="finance_loan_guarantee_offer_unavailable"):
            decide_loan_guarantee_offer(
                session,
                authority=authority,
                offer_id=offer.id,
                guarantor=outsider,
                decision="accepted",
                disclosure_digest=offer.disclosure_digest,
                now=now,
                request_id=uuid4(),
            )
        with pytest.raises(ValueError, match="finance_loan_guarantee_disclosure_changed"):
            decide_loan_guarantee_offer(
                session,
                authority=authority,
                offer_id=offer.id,
                guarantor=target,
                decision="accepted",
                disclosure_digest="0" * 64,
                now=now,
                request_id=uuid4(),
            )
        with pytest.raises(ValueError, match="finance_loan_guarantee_offer_expired"):
            decide_loan_guarantee_offer(
                session,
                authority=authority,
                offer_id=offer.id,
                guarantor=target,
                decision="accepted",
                disclosure_digest=offer.disclosure_digest,
                now=offer.expires_at,
                request_id=uuid4(),
            )

        response = decide_loan_guarantee_offer(
            session,
            authority=authority,
            offer_id=offer.id,
            guarantor=target,
            decision="accepted",
            disclosure_digest=offer.disclosure_digest,
            now=now,
            request_id=uuid4(),
        )
        assert response.state == "accepted"
        assert response.offer_id == offer.id and response.decision_audit_record_id is not None
        withdrawn_at = now + timedelta(seconds=1)
        with pytest.raises(ValueError, match="finance_loan_guarantee_consent_unavailable"):
            withdraw_loan_guarantee_consent(
                session,
                offer_id=offer.id,
                guarantor_identity_id=outsider.user_id,
                now=withdrawn_at,
                request_id=uuid4(),
            )
        receipt = withdraw_loan_guarantee_consent(
            session,
            offer_id=offer.id,
            guarantor_identity_id=target.user_id,
            now=withdrawn_at,
            request_id=uuid4(),
        )
        assert receipt.offer_id == offer.id and receipt.withdrawn_at == withdrawn_at
        assert receipt.withdrawal_audit_record_id != response.decision_audit_record_id
        assert response.state == "accepted"
        with pytest.raises(ValueError, match="finance_loan_guarantee_consent_withdrawn"):
            withdraw_loan_guarantee_consent(
                session,
                offer_id=offer.id,
                guarantor_identity_id=target.user_id,
                now=withdrawn_at,
                request_id=uuid4(),
            )
        assert session.scalar(select(func.count()).select_from(FinanceLoan)) == 0
