"""Historically linked Admin identities cannot fill multiple Finance approvals."""

import hashlib
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from secrets import token_urlsafe
from threading import Barrier
from uuid import UUID, uuid4

import pytest
from sqlalchemy import func, select, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session
from test_signup_http import (
    Setup,
    _create_active_personal_goal,
    _fund_synthetic_personal_wallet,
    _prepare_synthetic_goal_payment,
    kyc_reviewer,
)
from test_signup_http import setup as setup

from uvse_api.api.journeys import application, finance_requests
from uvse_api.api.journeys import finance_contribution_programs as contribution_routes
from uvse_api.core.config import Settings
from uvse_api.domains.audit.records.service import append_audit
from uvse_api.domains.finance.holds.service import create_hold
from uvse_api.domains.finance.ledger.models import FinanceJournalBatch
from uvse_api.domains.finance.ledger.service import JournalLine, ensure_account, post_journal
from uvse_api.domains.finance.policies.models import (
    FinanceApprovalPolicy,
    FinanceFeePolicy,
    FinanceQuote,
)
from uvse_api.domains.finance.requests.models import FinanceApprovalDecision, FinanceRequest
from uvse_api.domains.finance.wallets.models import FinanceWalletBalance
from uvse_api.domains.finance.wallets.service import ensure_organization_wallet
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.mfa.models import MfaFactor, MfaSessionProof
from uvse_api.domains.iam.persons.models import IdentityLinkRequest
from uvse_api.domains.iam.persons.service import SqlPersonLinkAuthority
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.organizations.contracts import ScopedRole
from uvse_api.domains.organizations.models import ExecutiveAppointment, Membership
from uvse_api.domains.organizations.service import SqlOrganizationAuthority


@pytest.mark.postgres
def test_identity_approval_locks_serialize_overlapping_pairs_in_stable_order(
    pg_engine: Engine,
) -> None:
    identity_ids = (uuid4(), uuid4())
    now = datetime.now(UTC)
    with Session(pg_engine) as session, session.begin():
        session.add_all(
            Identity(
                id=identity_id,
                email=f"identity-lock-{identity_id}@example.com",
                status="active",
                security_version=1,
                activated_at=now,
                email_verified_at=now,
            )
            for identity_id in identity_ids
        )

    ready = Barrier(2)

    def lock_pair(identity_pair: tuple[UUID, UUID]) -> bool:
        with Session(pg_engine) as session, session.begin():
            session.execute(text("SET LOCAL lock_timeout = '5s'"))
            ready.wait(timeout=5)
            SqlPersonLinkAuthority(session).lock_identities(identity_pair)
        return True

    with ThreadPoolExecutor(max_workers=2) as executor:
        first = executor.submit(lock_pair, identity_ids)
        second = executor.submit(lock_pair, (identity_ids[1], identity_ids[0]))
        assert first.result(timeout=10)
        assert second.result(timeout=10)


def _verified_reviewer(
    pg_engine: Engine,
    *,
    organization_id: UUID,
    role: str,
    kind: str,
    email: str,
) -> tuple[dict[str, str], UUID | None, UUID]:
    headers, assignment_id = kyc_reviewer(
        pg_engine,
        role=role,
        organization_id=organization_id,
        kind=kind,
        email=email,
    )
    token = headers["Authorization"].split(" ", 1)[1]
    token_digest = hashlib.sha256(token.encode()).hexdigest()
    with Session(pg_engine) as session, session.begin():
        identity_session = session.scalar(
            select(IdentitySession).where(IdentitySession.token_digest == token_digest)
        )
        assert identity_session is not None
        identity = session.get(Identity, identity_session.user_id)
        assert identity is not None
        now = session.scalar(select(func.clock_timestamp()))
        assert now is not None
        identity.email_verified_at = now
        from uvse_api.domains.compliance.kyc.models import KycCase

        session.add(KycCase(user_id=identity.id, state="verified", revision=1, updated_at=now))
        factor = MfaFactor(
            user_id=identity.id,
            enrollment_session_id=identity_session.id,
            state="verified",
            sealed_secret="test-encrypted-secret",
            created_at=now - timedelta(days=1),
            expires_at=now + timedelta(days=1),
            verified_at=now,
            last_counter=1,
            revision=1,
        )
        session.add(factor)
        session.flush()
        session.add(
            MfaSessionProof(
                session_id=identity_session.id,
                user_id=identity.id,
                factor_id=factor.id,
                factor_revision=1,
                security_version=identity_session.security_version,
                audience=identity_session.audience,
                method="totp",
                verified_at=now,
            )
        )
        identity_id = identity.id
    return headers, assignment_id, identity_id


def _link_admin_identities_through_client(
    setup: Setup,
    pg_engine: Engine,
    *,
    first_admin_headers: dict[str, str],
    first_admin_id: UUID,
    second_admin_headers: dict[str, str],
    second_admin_id: UUID,
    client_headers: dict[str, str],
    client_id: UUID,
) -> None:
    with Session(pg_engine) as session:
        client_identity = session.get(Identity, client_id)
        assert client_identity is not None
        client_email = client_identity.email

    for admin_headers, admin_id in (
        (first_admin_headers, first_admin_id),
        (second_admin_headers, second_admin_id),
    ):
        requested = setup.client.post(
            "/api/v1/admin/identity-links",
            headers=admin_headers,
            json={"target_email": client_email, "target_audience": "client"},
        )
        assert requested.status_code == 202, requested.text
        with Session(pg_engine) as session:
            link = session.scalar(
                select(IdentityLinkRequest).where(
                    IdentityLinkRequest.kind == "link",
                    IdentityLinkRequest.state == "pending",
                    IdentityLinkRequest.requester_id == admin_id,
                    IdentityLinkRequest.target_id == client_id,
                )
            )
            assert link is not None
            link_id = link.id
        accepted = setup.client.post(
            f"/api/v1/client/identity-links/{link_id}/accept",
            headers=client_headers,
        )
        assert accepted.status_code == 200, accepted.text

    unlink_requested = setup.client.post(
        "/api/v1/admin/identity-links/unlink-request",
        headers=first_admin_headers,
        json={"target_identity_id": str(client_id), "target_audience": "client"},
    )
    assert unlink_requested.status_code == 202, unlink_requested.text
    with Session(pg_engine) as session:
        unlink = session.scalar(
            select(IdentityLinkRequest).where(
                IdentityLinkRequest.kind == "unlink",
                IdentityLinkRequest.state == "pending",
                IdentityLinkRequest.requester_id == first_admin_id,
                IdentityLinkRequest.target_id == client_id,
            )
        )
        assert unlink is not None
        unlink_id = unlink.id
    unlinked = setup.client.post(
        f"/api/v1/client/identity-links/{unlink_id}/unlink-accept",
        headers=client_headers,
    )
    assert unlinked.status_code == 200, unlinked.text
    with Session(pg_engine) as session:
        authority = SqlPersonLinkAuthority(session)
        assert authority.shared_person(first_admin_id, second_admin_id) is None
        assert authority.ever_shared_person(first_admin_id, second_admin_id)


def _prepare_grow_release(
    setup: Setup,
    pg_engine: Engine,
    *,
    release_type: str,
    suffix: str,
) -> tuple[
    UUID,
    dict[str, str],
    UUID,
    dict[str, str],
    UUID,
    dict[str, str],
    UUID,
    dict[str, str],
    UUID,
    UUID,
]:
    from uvse_api.domains.finance.contribution_programs.models import (
        ContributionCycle,
        ContributionPaymentAllocation,
        ContributionPayout,
        ContributionRefund,
    )

    member_headers, _, member_id = _verified_reviewer(
        pg_engine,
        organization_id=setup.cbo_id,
        role="member",
        kind="cbo",
        email=f"{suffix}-member@example.com",
    )
    bridge_headers, _, bridge_id = _verified_reviewer(
        pg_engine,
        organization_id=setup.cbo_id,
        role="member",
        kind="cbo",
        email=f"{suffix}-link-bridge@example.com",
    )
    owner_headers, _, owner_id = _verified_reviewer(
        pg_engine,
        organization_id=setup.cbo_id,
        role="cbo_admin",
        kind="cbo",
        email=f"{suffix}-owner@example.com",
    )
    branch_headers, _, branch_id = _verified_reviewer(
        pg_engine,
        organization_id=setup.branch_id,
        role="branch_admin",
        kind="branch",
        email=f"{suffix}-branch@example.com",
    )
    distinct_owner_headers, _, distinct_owner_id = _verified_reviewer(
        pg_engine,
        organization_id=setup.cbo_id,
        role="cbo_admin",
        kind="cbo",
        email=f"{suffix}-distinct-owner@example.com",
    )
    target_minor = 15_000 if release_type == "payout" else 20_000
    funded_minor = target_minor if release_type == "payout" else 10_000
    _, cycle_id, participation_id = _create_active_personal_goal(
        setup,
        member_headers=member_headers,
        admin_headers=owner_headers,
        title=f"{suffix} personal goal",
        target_minor=target_minor,
    )
    with Session(pg_engine) as session, session.begin():
        source_wallet_id = _fund_synthetic_personal_wallet(
            session, identity_id=member_id, amount_minor=funded_minor
        )

    payment_minor = target_minor if release_type == "payout" else 6_000
    _prepare_synthetic_goal_payment(pg_engine, member_headers, member_id)
    payment = setup.client.post(
        f"/api/v1/client/grow/contribution-cycles/{cycle_id}/payments",
        headers={**member_headers, "Idempotency-Key": token_urlsafe(24)},
        json={
            "participation_id": str(participation_id),
            "amount_minor": str(payment_minor),
            "wallet_pin": "123456",
        },
    )
    assert payment.status_code == 201, payment.text
    with Session(pg_engine) as session:
        cycle_version = session.scalar(
            select(ContributionCycle.version).where(ContributionCycle.id == cycle_id)
        )
    assert cycle_version is not None

    closeout_type = "completion" if release_type == "payout" else "end"
    closeout = setup.client.post(
        f"/api/v1/client/grow/contribution-cycles/{cycle_id}/closeout",
        headers={**member_headers, "Idempotency-Key": token_urlsafe(24)},
        json={
            "request_type": closeout_type,
            "expected_cycle_version": cycle_version,
            "reason": f"The {suffix} test requests a {closeout_type}.",
        },
    )
    assert closeout.status_code == 201, closeout.text
    decision = setup.client.post(
        f"/api/v1/admin/grow/contribution-closeouts/{closeout.json()['closeout_id']}/decision",
        headers={**owner_headers, "Idempotency-Key": token_urlsafe(24)},
        json={"decision": "approve", "expected_cycle_version": closeout.json()["cycle_version"]},
    )
    assert decision.status_code == 200, decision.text
    assert decision.json()["resolution_type"] == release_type
    if release_type == "payout":
        release_id = UUID(decision.json()["resolution_id"])
        with Session(pg_engine) as session:
            release = session.get(ContributionPayout, release_id)
            assert release is not None
    else:
        with Session(pg_engine) as session:
            allocation = session.scalar(
                select(ContributionPaymentAllocation).where(
                    ContributionPaymentAllocation.cycle_id == cycle_id
                )
            )
            assert allocation is not None
            release = session.scalar(
                select(ContributionRefund).where(
                    ContributionRefund.payment_allocation_id == allocation.id
                )
            )
            assert release is not None
            release_id = release.id
    return (
        release_id,
        branch_headers,
        branch_id,
        owner_headers,
        owner_id,
        distinct_owner_headers,
        distinct_owner_id,
        bridge_headers,
        bridge_id,
        source_wallet_id,
    )


@pytest.mark.postgres
def test_finance_eligible_approver_count_collapses_historically_linked_identities(
    setup: Setup,
    pg_engine: Engine,
) -> None:
    from uvse_api.api.journeys.finance_requests import _eligible_distinct_approver_person_keys

    first_headers, _, first_id = _verified_reviewer(
        pg_engine,
        organization_id=setup.group_id,
        role="group_leader",
        kind="group",
        email="capacity-first@example.com",
    )
    second_headers, _, second_id = _verified_reviewer(
        pg_engine,
        organization_id=setup.group_id,
        role="group_leader",
        kind="group",
        email="capacity-second@example.com",
    )
    bridge_headers, _, bridge_id = _verified_reviewer(
        pg_engine,
        organization_id=setup.cbo_id,
        role="member",
        kind="cbo",
        email="capacity-link-bridge@example.com",
    )
    _, _, requester_id = _verified_reviewer(
        pg_engine,
        organization_id=setup.cbo_id,
        role="member",
        kind="cbo",
        email="capacity-requester@example.com",
    )
    _link_admin_identities_through_client(
        setup,
        pg_engine,
        first_admin_headers=first_headers,
        first_admin_id=first_id,
        second_admin_headers=second_headers,
        second_admin_id=second_id,
        client_headers=bridge_headers,
        client_id=bridge_id,
    )

    with Session(pg_engine) as session, session.begin():
        now = session.scalar(select(func.clock_timestamp()))
        assert now is not None
        organization_authority = SqlOrganizationAuthority(session)
        approvers = organization_authority.assignments_for_scope(
            setup.group_id, ScopedRole.GROUP_LEADER, now=now, lock=True
        )
        assert {row.user_id for row in approvers} == {first_id, second_id}
        person_links = SqlPersonLinkAuthority(session)
        unrelated_requester_capacity = _eligible_distinct_approver_person_keys(
            person_links, requester_id, approvers
        )
        linked_requester_capacity = _eligible_distinct_approver_person_keys(
            person_links, bridge_id, approvers
        )

    # The two assignment rows represent one human after the historical link.
    assert len(unrelated_requester_capacity) == 1
    assert len(unrelated_requester_capacity) < 2
    # An approver historically linked to the requester is not eligible either.
    assert linked_requester_capacity == set()


@pytest.mark.postgres
def test_finance_approvals_reject_historically_linked_admin_identity(
    setup: Setup,
    pg_engine: Engine,
) -> None:
    first_headers, _, first_admin_id = _verified_reviewer(
        pg_engine,
        organization_id=setup.group_id,
        role="group_leader",
        kind="group",
        email="approval-first@example.com",
    )
    second_headers, _, second_admin_id = _verified_reviewer(
        pg_engine,
        organization_id=setup.group_id,
        role="group_leader",
        kind="group",
        email="approval-linked@example.com",
    )
    distinct_headers, _, _ = _verified_reviewer(
        pg_engine,
        organization_id=setup.group_id,
        role="group_leader",
        kind="group",
        email="approval-distinct@example.com",
    )
    client_headers, _, client_id = _verified_reviewer(
        pg_engine,
        organization_id=setup.cbo_id,
        role="member",
        kind="cbo",
        email="approval-link-bridge@example.com",
    )

    now = datetime.now(UTC) - timedelta(seconds=1)
    request_id = uuid4()
    with Session(pg_engine) as session, session.begin():
        admin_session = session.scalar(
            select(IdentitySession).where(
                IdentitySession.token_digest
                == hashlib.sha256(setup.admin_token.encode()).hexdigest()
            )
        )
        assert admin_session is not None
        requester = Identity(
            email="approval-requester@example.com",
            status="active",
            security_version=1,
            activated_at=now,
            email_verified_at=now,
        )
        session.add(requester)
        session.flush()
        membership = Membership(
            user_id=requester.id,
            cbo_id=setup.cbo_id,
            cbo_kind="cbo",
            group_id=setup.group_id,
            group_parent_id=setup.cbo_id,
            state="active",
            starts_at=now,
        )
        session.add(membership)
        session.flush()
        appointment = ExecutiveAppointment(
            membership_id=membership.id,
            member_user_id=requester.id,
            organization_id=setup.group_id,
            organization_kind="group",
            office="secretary",
            state="active",
            appointed_by=admin_session.user_id,
            appointed_at=now,
            version=1,
        )
        session.add(appointment)
        group_scope = SqlOrganizationAuthority(session).scope(setup.group_id)
        cbo_scope = SqlOrganizationAuthority(session).scope(setup.cbo_id)
        assert group_scope is not None and cbo_scope is not None
        source_wallet = ensure_organization_wallet(session, scope=group_scope)
        destination_wallet = ensure_organization_wallet(session, scope=cbo_scope)
        cash_account = ensure_account(
            session,
            code="finance:test:approval-identity-cash",
            name="Finance approval identity test cash",
            account_type="asset",
            normal_side="debit",
        )
        funding_audit = append_audit(
            session,
            actor_type="system",
            action="finance.test.approval_identity_funded",
            resource_type="finance_wallet",
            resource_id=source_wallet.id,
            scope_id=setup.group_id,
            request_id=uuid4(),
            outcome="success",
        )
        post_journal(
            session,
            source_type="finance.test.approval_identity_funding",
            source_id=uuid4(),
            audit_record_id=funding_audit.id,
            lines=(
                JournalLine(cash_account, "debit", 30_000),
                JournalLine(source_wallet.ledger_account_id, "credit", 30_000),
            ),
        )
        policy_id, fee_policy_id, quote_id = uuid4(), uuid4(), uuid4()
        policy_created_audit = append_audit(
            session,
            actor_type="system",
            action="finance.test.approval_policy_created",
            resource_type="finance_approval_policy",
            resource_id=policy_id,
            request_id=uuid4(),
            outcome="success",
        )
        policy_published_audit = append_audit(
            session,
            actor_type="system",
            action="finance.test.approval_policy_published",
            resource_type="finance_approval_policy",
            resource_id=policy_id,
            request_id=uuid4(),
            outcome="success",
        )
        fee_created_audit = append_audit(
            session,
            actor_type="system",
            action="finance.test.fee_policy_created",
            resource_type="finance_fee_policy",
            resource_id=fee_policy_id,
            request_id=uuid4(),
            outcome="success",
        )
        fee_published_audit = append_audit(
            session,
            actor_type="system",
            action="finance.test.fee_policy_published",
            resource_type="finance_fee_policy",
            resource_id=fee_policy_id,
            request_id=uuid4(),
            outcome="success",
        )
        policy = FinanceApprovalPolicy(
            id=policy_id,
            policy_key=f"test-approval-{policy_id}",
            version=1,
            state="published",
            created_by=admin_session.user_id,
            created_audit_record_id=policy_created_audit.id,
            published_audit_record_id=policy_published_audit.id,
            published_at=now,
            effective_at=now,
        )
        fee_policy = FinanceFeePolicy(
            id=fee_policy_id,
            policy_key=f"test-fee-{fee_policy_id}",
            version=1,
            state="published",
            threshold_minor=0,
            rate_basis_points=0,
            created_by=admin_session.user_id,
            created_audit_record_id=fee_created_audit.id,
            published_audit_record_id=fee_published_audit.id,
            published_at=now,
            effective_at=now,
        )
        session.add_all([policy, fee_policy])
        session.flush()
        quote_audit = append_audit(
            session,
            actor_type="system",
            action="finance.test.approval_identity_quote",
            resource_type="finance_quote",
            resource_id=quote_id,
            request_id=uuid4(),
            outcome="success",
        )
        session.add(
            FinanceQuote(
                id=quote_id,
                actor_id=requester.id,
                source_wallet_id=source_wallet.id,
                destination_wallet_id=destination_wallet.id,
                recipient_ciphertext=None,
                recipient_digest=None,
                recipient_last_four=None,
                operation="internal_transfer",
                amount_minor=10_000,
                platform_fee_minor=0,
                provider_charge_minor=0,
                total_debit_minor=10_000,
                fee_policy_id=fee_policy.id,
                approval_policy_id=policy.id,
                fee_policy_version=1,
                approval_policy_version=1,
                required_source_approvals=2,
                snapshot_digest="a" * 64,
                audit_record_id=quote_audit.id,
                state="consumed",
                invalidation_reason=None,
                expires_at=now + timedelta(hours=1),
            )
        )
        request_audit = append_audit(
            session,
            actor_type="system",
            action="finance.test.approval_identity_request",
            resource_type="finance_request",
            resource_id=request_id,
            scope_id=setup.group_id,
            request_id=uuid4(),
            outcome="success",
        )
        session.add(
            FinanceRequest(
                id=request_id,
                quote_id=quote_id,
                operation="internal_transfer",
                source_wallet_id=source_wallet.id,
                destination_wallet_id=destination_wallet.id,
                currency="KES",
                source_organization_id=setup.group_id,
                source_kind="group",
                requester_id=requester.id,
                requester_audience="client",
                requester_appointment_id=appointment.id,
                requester_assignment_id=None,
                requester_person_key=SqlPersonLinkAuthority(session).person_key(requester.id),
                amount_minor=10_000,
                platform_fee_minor=0,
                total_debit_minor=10_000,
                approval_policy_id=policy.id,
                approval_policy_version=1,
                required_approvals=2,
                snapshot_digest="a" * 64,
                justification="Test separate approval identities",
                state="pending_approval",
                expires_at=now + timedelta(hours=1),
                created_audit_id=request_audit.id,
                revision=1,
            )
        )
        create_hold(
            session,
            wallet_id=source_wallet.id,
            source_type="finance.request",
            source_id=request_id,
            amount_minor=10_000,
            expires_at=now + timedelta(hours=1),
        )
        source_wallet_id, destination_wallet_id = source_wallet.id, destination_wallet.id

    first_decision = setup.client.post(
        f"/api/v1/admin/finance/requests/{request_id}/decision",
        headers={**first_headers, "Idempotency-Key": token_urlsafe(24)},
        json={"approve": True},
    )
    assert first_decision.status_code == 200, first_decision.text
    assert first_decision.json()["completed_approvals"] == 1
    assert first_decision.json()["request"]["state"] == "pending_approval"

    _link_admin_identities_through_client(
        setup,
        pg_engine,
        first_admin_headers=first_headers,
        first_admin_id=first_admin_id,
        second_admin_headers=second_headers,
        second_admin_id=second_admin_id,
        client_headers=client_headers,
        client_id=client_id,
    )

    duplicate_human_decision = setup.client.post(
        f"/api/v1/admin/finance/requests/{request_id}/decision",
        headers={**second_headers, "Idempotency-Key": token_urlsafe(24)},
        json={"approve": True},
    )
    assert duplicate_human_decision.status_code == 409, duplicate_human_decision.text
    assert duplicate_human_decision.json()["error"]["code"] == "finance_request_duplicate_approver"
    with Session(pg_engine) as session:
        request_row = session.get(FinanceRequest, request_id)
        source_balance = session.get(FinanceWalletBalance, source_wallet_id)
        destination_balance = session.get(FinanceWalletBalance, destination_wallet_id)
        assert (
            request_row is not None
            and source_balance is not None
            and destination_balance is not None
        )
        assert request_row.state == "pending_approval" and request_row.journal_batch_id is None
        assert (source_balance.posted_minor, source_balance.held_minor) == (30_000, 10_000)
        assert (destination_balance.posted_minor, destination_balance.held_minor) == (0, 0)
        assert (
            session.scalar(
                select(func.count())
                .select_from(FinanceApprovalDecision)
                .where(FinanceApprovalDecision.request_id == request_id)
            )
            == 1
        )
        assert (
            session.scalar(
                select(func.count())
                .select_from(FinanceJournalBatch)
                .where(
                    FinanceJournalBatch.source_type == "finance.transfer",
                    FinanceJournalBatch.source_id == request_id,
                )
            )
            == 0
        )

    distinct_decision = setup.client.post(
        f"/api/v1/admin/finance/requests/{request_id}/decision",
        headers={**distinct_headers, "Idempotency-Key": token_urlsafe(24)},
        json={"approve": True},
    )
    assert distinct_decision.status_code == 200, distinct_decision.text
    assert distinct_decision.json()["completed_approvals"] == 2
    assert distinct_decision.json()["request"]["state"] == "posted"
    with Session(pg_engine) as session:
        request_row = session.get(FinanceRequest, request_id)
        source_balance = session.get(FinanceWalletBalance, source_wallet_id)
        destination_balance = session.get(FinanceWalletBalance, destination_wallet_id)
        assert (
            request_row is not None
            and source_balance is not None
            and destination_balance is not None
        )
        assert request_row.journal_batch_id is not None
        assert (source_balance.posted_minor, source_balance.held_minor) == (20_000, 0)
        assert (destination_balance.posted_minor, destination_balance.held_minor) == (10_000, 0)
        assert (
            session.scalar(
                select(func.count())
                .select_from(FinanceApprovalDecision)
                .where(FinanceApprovalDecision.request_id == request_id)
            )
            == 2
        )
        assert (
            session.scalar(
                select(func.count())
                .select_from(FinanceJournalBatch)
                .where(
                    FinanceJournalBatch.source_type == "finance.transfer",
                    FinanceJournalBatch.source_id == request_id,
                )
            )
            == 1
        )


@pytest.mark.postgres
@pytest.mark.parametrize("release_type", ("payout", "refund"))
def test_grow_release_requires_historically_distinct_admins(
    setup: Setup,
    pg_engine: Engine,
    release_type: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from uvse_api.domains.finance.contribution_programs.models import (
        ContributionPayout,
        ContributionRefund,
    )

    monkeypatch.setattr(finance_requests, "get_settings", application.get_settings)
    monkeypatch.setattr(
        contribution_routes,
        "get_settings",
        lambda: Settings(environment="test", finance_calendar_timezone="Africa/Nairobi"),
    )
    (
        release_id,
        branch_headers,
        branch_id,
        linked_owner_headers,
        linked_owner_id,
        distinct_owner_headers,
        distinct_owner_id,
        bridge_headers,
        bridge_id,
        _source_wallet_id,
    ) = _prepare_grow_release(
        setup,
        pg_engine,
        release_type=release_type,
        suffix=f"linked-{release_type}",
    )
    release_route = "payouts" if release_type == "payout" else "refunds"
    release_model = ContributionPayout if release_type == "payout" else ContributionRefund
    source_type = f"finance.contribution.{release_type}"
    branch_approval = setup.client.post(
        f"/api/v1/admin/grow/contribution-{release_route}/{release_id}/approve/branch_custodian",
        headers={**branch_headers, "Idempotency-Key": token_urlsafe(24)},
    )
    assert branch_approval.status_code == 200, branch_approval.text
    assert branch_approval.json()["state"] == "approved"

    _link_admin_identities_through_client(
        setup,
        pg_engine,
        first_admin_headers=branch_headers,
        first_admin_id=branch_id,
        second_admin_headers=linked_owner_headers,
        second_admin_id=linked_owner_id,
        client_headers=bridge_headers,
        client_id=bridge_id,
    )

    duplicate_human_approval = setup.client.post(
        f"/api/v1/admin/grow/contribution-{release_route}/{release_id}/approve/owner_admin",
        headers={**linked_owner_headers, "Idempotency-Key": token_urlsafe(24)},
    )
    assert duplicate_human_approval.status_code == 403, duplicate_human_approval.text
    assert duplicate_human_approval.json()["error"]["code"] == "access_denied"
    with Session(pg_engine) as session:
        release = session.get(release_model, release_id)
        assert release is not None
        assert release.state == "approved"
        assert release.branch_approved_by == branch_id
        assert release.owner_approved_by is None
        assert release.journal_batch_id is None
        assert (
            session.scalar(
                select(func.count())
                .select_from(FinanceJournalBatch)
                .where(
                    FinanceJournalBatch.source_type == source_type,
                    FinanceJournalBatch.source_id == release_id,
                )
            )
            == 0
        )

    distinct_approval = setup.client.post(
        f"/api/v1/admin/grow/contribution-{release_route}/{release_id}/approve/owner_admin",
        headers={**distinct_owner_headers, "Idempotency-Key": token_urlsafe(24)},
    )
    assert distinct_approval.status_code == 200, distinct_approval.text
    assert distinct_approval.json()["state"] == "posted"
    with Session(pg_engine) as session:
        release = session.get(release_model, release_id)
        assert release is not None
        assert release.state == "posted"
        assert release.branch_approved_by == branch_id
        assert release.owner_approved_by == distinct_owner_id
        assert release.journal_batch_id is not None
        assert (
            session.scalar(
                select(func.count())
                .select_from(FinanceJournalBatch)
                .where(
                    FinanceJournalBatch.source_type == source_type,
                    FinanceJournalBatch.source_id == release_id,
                )
            )
            == 1
        )
