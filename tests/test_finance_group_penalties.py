"""Member-specific deadline assessment and concurrent replay for Group MGR."""

from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from hmac import digest
from secrets import token_urlsafe
from uuid import UUID, uuid4

import pytest
from conftest import migration_config
from sqlalchemy import Engine, func, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session
from test_finance_fixed_deposits import _publish_kyc_requirement
from test_finance_lending_api import _add_recent_totp_proof
from test_signup_http import (
    Setup,
    _fund_synthetic_personal_wallet,
    _seed_contribution_client_member,
)
from test_signup_http import setup as setup

from alembic import command
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.contribution_programs.models import (
    ContributionCycle,
    ContributionCycleParticipation,
    ContributionParticipation,
    ContributionPaymentAllocation,
    ContributionPaymentCommand,
    ContributionProgram,
)
from uvse_api.domains.finance.contribution_programs.service import ensure_branch_escrow
from uvse_api.domains.finance.holds.models import FinanceHold
from uvse_api.domains.finance.ledger.models import FinanceJournalBatch
from uvse_api.domains.finance.ledger.service import JournalLine, ensure_account, post_journal
from uvse_api.domains.finance.wallets.service import ensure_personal_wallet
from uvse_api.domains.iam.identities.service import create_identity
from uvse_api.domains.organizations.models import Membership, Organization
from uvse_api.domains.organizations.service import SqlOrganizationAuthority


def _enrolled_fixture(pg_engine, *, payments_posted_after_deadline: bool):
    with Session(pg_engine) as session, session.begin():
        parent = None
        branch_id = None
        for kind in ("foundation", "branch", "cbo", "group"):
            row = Organization(
                kind=kind,
                name=f"Penalty {kind}",
                parent_id=parent.id if parent else None,
                parent_kind=parent.kind if parent else None,
            )
            session.add(row)
            session.flush()
            parent = row
            if kind == "branch":
                branch_id = row.id
        assert parent is not None and branch_id is not None
        group_id = parent.id
        member_rows = [
            create_identity(
                session, email=f"penalty-member-{index}@example.com", request_id=uuid4()
            )
            for index in range(3)
        ]
        program = ContributionProgram(
            owner_type="organization",
            owner_organization_id=group_id,
            scope_organization_id=group_id,
            initiator_identity_id=member_rows[0].id,
            program_type="merry_go_round",
            funding_mode="rotation",
            title="Penalty cycle fixture",
            beneficiary_type="organization",
            beneficiary_organization_id=group_id,
            state="active",
        )
        session.add(program)
        session.flush()
        escrow = ensure_branch_escrow(
            session, authority=SqlOrganizationAuthority(session), branch_organization_id=branch_id
        )
        clock = datetime.now(UTC)
        due_at = (
            clock - timedelta(hours=1)
            if payments_posted_after_deadline
            else clock + timedelta(hours=1)
        )
        cycle = ContributionCycle(
            program_id=program.id,
            cycle_number=1,
            program_version=1,
            target_minor=300_000,
            escrow_account_id=escrow.id,
            collected_minor=125_000,
            state="active",
            due_at=due_at,
        )
        session.add(cycle)
        session.flush()
        cash = ensure_account(
            session,
            code="test:penalty:cash",
            name="Penalty fixture cash",
            account_type="asset",
            normal_side="debit",
        )
        enrolled_members: list[tuple[UUID, UUID]] = []
        for index, (member, amount_minor) in enumerate(
            zip(member_rows, (100_000, 25_000, 0), strict=True)
        ):
            participation = ContributionParticipation(
                program_id=program.id,
                target_type="member",
                identity_id=member.id,
                state="approved",
                assigned_minor=100_000,
            )
            session.add(participation)
            session.flush()
            enrollment = ContributionCycleParticipation(
                cycle_id=cycle.id,
                participation_id=participation.id,
                assigned_minor=100_000,
                state="opted_out" if index == 2 else "enrolled",
            )
            session.add(enrollment)
            session.flush()
            enrolled_members.append((enrollment.id, member.id))
            if not amount_minor:
                continue
            wallet = ensure_personal_wallet(session, identity_id=member.id)
            payment_id = uuid4()
            audit = append_audit(
                session,
                actor_type="system",
                action="finance.test.penalty_fixture",
                resource_type="finance_contribution_cycle",
                resource_id=cycle.id,
                scope_id=group_id,
                request_id=uuid4(),
                outcome="success",
            )
            post_journal(
                session,
                source_type="test.penalty.funded",
                source_id=wallet.id,
                audit_record_id=audit.id,
                lines=(
                    JournalLine(cash, "debit", amount_minor),
                    JournalLine(wallet.ledger_account_id, "credit", amount_minor),
                ),
            )
            journal = post_journal(
                session,
                source_type="finance.contribution.payment",
                source_id=payment_id,
                audit_record_id=audit.id,
                lines=(
                    JournalLine(wallet.ledger_account_id, "debit", amount_minor),
                    JournalLine(escrow.ledger_account_id, "credit", amount_minor),
                ),
            )
            session.add(
                ContributionPaymentCommand(
                    id=payment_id,
                    cycle_id=cycle.id,
                    participation_id=participation.id,
                    payer_identity_id=member.id,
                    source_wallet_id=wallet.id,
                    amount_minor=amount_minor,
                    idempotency_key=uuid4(),
                    state="posted",
                    journal_batch_id=journal,
                    audit_record_id=audit.id,
                )
            )
            session.flush()
            session.add(
                ContributionPaymentAllocation(
                    program_id=program.id,
                    cycle_id=cycle.id,
                    participation_id=participation.id,
                    payer_identity_id=member.id,
                    source_wallet_id=wallet.id,
                    escrow_account_id=escrow.id,
                    payment_command_id=payment_id,
                    journal_batch_id=journal,
                    amount_minor=amount_minor,
                )
            )
    return group_id, enrolled_members, due_at


@pytest.mark.postgres
@pytest.mark.parametrize("payments_posted_after_deadline", (False, True))
def test_group_penalty_assesses_only_the_unpaid_enrolled_member_in_the_cycle(
    pg_engine, payments_posted_after_deadline: bool
) -> None:
    from uvse_api.api.journeys.finance_group_penalties import run_group_penalty_assessments
    from uvse_api.domains.finance.contributions.models import FinanceGroupPenaltyAssessment

    group_id, enrolled_members, due_at = _enrolled_fixture(
        pg_engine, payments_posted_after_deadline=payments_posted_after_deadline
    )

    assert run_group_penalty_assessments(pg_engine, now=due_at, limit=10) == 0
    now = due_at + timedelta(microseconds=1)
    with ThreadPoolExecutor(max_workers=2) as pool:
        assessed = sum(
            pool.map(
                lambda _: run_group_penalty_assessments(pg_engine, now=now, limit=10), range(2)
            )
        )
        assert assessed == (2 if payments_posted_after_deadline else 1)
    assert run_group_penalty_assessments(pg_engine, now=now, limit=10) == 0

    with Session(pg_engine) as session:
        assessments = list(session.scalars(select(FinanceGroupPenaltyAssessment)))
        observed = {
            (row.cycle_participation_id, row.member_id): row.outstanding_at_due_minor
            for row in assessments
        }
        expected = (
            {enrolled_members[0]: 100_000, enrolled_members[1]: 100_000}
            if payments_posted_after_deadline
            else {enrolled_members[1]: 75_000}
        )
        assert observed == expected
        assert all(
            row.group_id == group_id and row.amount_minor == 10_000 and row.due_at == due_at
            for row in assessments
        )
        assert session.scalar(select(func.count()).select_from(FinanceJournalBatch)) == 4
        assert session.scalar(select(func.count()).select_from(FinanceHold)) == 0

        with pytest.raises(DBAPIError, match="Group penalty assessment is immutable"):
            with session.begin_nested():
                session.execute(
                    text("UPDATE uvse_finance_group_penalty_assessment SET amount_minor = 1")
                )

    with pg_engine.begin() as connection:
        config = migration_config()
        config.attributes["connection"] = connection
        with pytest.raises(RuntimeError, match="Group penalty assessment history must be retained"):
            command.downgrade(config, "0091_cbo_subscription_overdue")


@pytest.mark.postgres
def test_missed_start_never_creates_or_collects_a_group_penalty(pg_engine) -> None:
    from uvse_api.api.journeys.finance_group_penalties import run_group_penalty_assessments
    from uvse_api.api.journeys.finance_group_penalty_payments import pay_group_penalty
    from uvse_api.api.journeys.transport import JourneyError
    from uvse_api.domains.finance.contributions.models import (
        FinanceGroupPenaltyAssessment,
        FinanceGroupPenaltyPayment,
    )
    from uvse_api.domains.organizations.contracts import MembershipSnapshot

    group_id, enrolled_members, due_at = _enrolled_fixture(
        pg_engine, payments_posted_after_deadline=True
    )
    cycle_participant_id, member_id = enrolled_members[0]
    with Session(pg_engine) as session, session.begin():
        snapshot = session.get(ContributionCycleParticipation, cycle_participant_id)
        assert snapshot is not None
        original = session.get(ContributionCycle, snapshot.cycle_id)
        assert original is not None
        missed = ContributionCycle(
            program_id=original.program_id,
            cycle_number=2,
            program_version=original.program_version,
            target_minor=snapshot.assigned_minor,
            escrow_account_id=original.escrow_account_id,
            state="expired",
            starts_at=due_at - timedelta(days=1),
            due_at=due_at,
            ended_at=due_at,
        )
        session.add(missed)
        session.flush()
        append_audit(
            session,
            actor_type="system",
            action="finance.contribution.cycle_expired",
            resource_type="finance_contribution_cycle",
            resource_id=missed.id,
            scope_id=group_id,
            request_id=uuid4(),
            outcome="success",
        )
        missed_cycle_id = missed.id
        assignment = ContributionCycleParticipation(
            cycle_id=missed.id,
            participation_id=snapshot.participation_id,
            assigned_minor=snapshot.assigned_minor,
        )
        session.add(assignment)
        session.flush()
        missed_assignment_id = assignment.id
        missed_amount = assignment.assigned_minor

    assert run_group_penalty_assessments(pg_engine, limit=10) == 2
    with Session(pg_engine) as session, session.begin():
        assert session.get(FinanceGroupPenaltyAssessment, missed_assignment_id) is None
        # Preserve an assessment written by the older sandbox job, but deny a new debit.
        audit = append_audit(
            session,
            actor_type="system",
            action="finance.contribution.mgr.penalty_assessed",
            resource_type="finance_contribution_cycle_participation",
            resource_id=missed_assignment_id,
            scope_id=group_id,
            request_id=uuid4(),
            outcome="success",
        )
        session.add(
            FinanceGroupPenaltyAssessment(
                cycle_participation_id=missed_assignment_id,
                member_id=member_id,
                group_id=group_id,
                currency="KES",
                amount_minor=10_000,
                outstanding_at_due_minor=missed_amount,
                policy_version=1,
                due_at=due_at,
                assessed_at=due_at + timedelta(seconds=1),
                audit_record_id=audit.id,
            )
        )
        session.flush()
        group = SqlOrganizationAuthority(session).scope(group_id)
        assert group is not None
        member = MembershipSnapshot(uuid4(), member_id, group.ancestry[1], group_id, group)
        with pytest.raises(JourneyError, match="finance_group_penalty_assessment_not_effective"):
            pay_group_penalty(
                session,
                assessment_id=missed_assignment_id,
                membership=member,
                request_id=uuid4(),
                environment="test",
            )
        missed = session.get(ContributionCycle, missed_cycle_id)
        assert missed is not None
        # An extension could set this state without ever opening the underlying round.
        missed.state = "active"
        session.flush()
        with pytest.raises(JourneyError, match="finance_group_penalty_assessment_not_effective"):
            pay_group_penalty(
                session,
                assessment_id=missed_assignment_id,
                membership=member,
                request_id=uuid4(),
                environment="test",
            )
        assert session.get(FinanceGroupPenaltyAssessment, missed_assignment_id) is not None
        assert session.get(FinanceGroupPenaltyPayment, missed_assignment_id) is None
        assert session.scalar(select(func.count()).select_from(FinanceJournalBatch)) == 4


@pytest.mark.postgres
def test_restricted_member_can_settle_an_existing_penalty_only_in_the_sandbox(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    from uvse_api.api.journeys import application, finance_requests
    from uvse_api.api.journeys.finance_group_penalties import run_group_penalty_assessments
    from uvse_api.domains.finance.wallets.models import FinanceWalletBalance
    from uvse_api.domains.iam.credentials.passwords import hash_password
    from uvse_api.domains.iam.sessions.models import IdentitySession
    from uvse_api.domains.iam.wallet_pin.models import WalletPin

    monkeypatch.setattr(finance_requests, "get_settings", lambda: application.get_settings())
    headers, member_id, _ = _seed_contribution_client_member(
        setup, pg_engine, email="penalty-existing-obligation@example.test", group_id=setup.group_id
    )
    _, peer_id, _ = _seed_contribution_client_member(
        setup, pg_engine, email="penalty-existing-peer@example.test", group_id=setup.group_id
    )
    with Session(pg_engine) as session, session.begin():
        pin_digest = digest(
            b"p" * 64, b"uvse.wallet-pin.v1\0" + member_id.bytes + b"\0" + b"123456", "sha256"
        ).hex()
        session.add(
            WalletPin(
                user_id=member_id,
                password_hash=hash_password(pin_digest),
                pepper_version="v1",
                revision=1,
                failed_attempts=0,
            )
        )
        wallet_id = _fund_synthetic_personal_wallet(
            session, identity_id=member_id, amount_minor=25_000
        )
        program = ContributionProgram(
            owner_type="organization",
            owner_organization_id=setup.group_id,
            scope_organization_id=setup.group_id,
            initiator_identity_id=member_id,
            program_type="merry_go_round",
            funding_mode="rotation",
            title="Restricted member existing penalty",
            beneficiary_type="organization",
            beneficiary_organization_id=setup.group_id,
            state="active",
        )
        session.add(program)
        session.flush()
        now = session.execute(select(func.clock_timestamp())).scalar_one()
        cycle = ContributionCycle(
            program_id=program.id,
            cycle_number=1,
            program_version=program.version,
            target_minor=100_000,
            state="active",
            starts_at=now - timedelta(days=7),
            due_at=now - timedelta(days=2),
        )
        session.add(cycle)
        session.flush()
        assignments = {}
        for identity_id in (member_id, peer_id):
            participation = ContributionParticipation(
                program_id=program.id,
                target_type="member",
                identity_id=identity_id,
                state="approved",
                assigned_minor=50_000,
            )
            session.add(participation)
            session.flush()
            assignment = ContributionCycleParticipation(
                cycle_id=cycle.id,
                participation_id=participation.id,
                assigned_minor=50_000,
            )
            session.add(assignment)
            session.flush()
            assignments[identity_id] = assignment.id
        _publish_kyc_requirement(
            session,
            setup,
            published_at=now - timedelta(days=2),
            notice_effective_at=now - timedelta(days=1),
        )
    assert run_group_penalty_assessments(pg_engine) == 2
    _add_recent_totp_proof(pg_engine, headers)
    headers = {**headers, "Idempotency-Key": token_urlsafe(24)}
    body = {"wallet_pin": "123456"}
    denied_new = setup.client.post(
        "/api/v1/client/finance/personal-savings/funding",
        headers={**headers, "Idempotency-Key": token_urlsafe(24)},
        json={**body, "amount_minor": 1_000},
    )
    assert denied_new.status_code == 403, denied_new.text
    assert denied_new.json()["error"]["code"] == "finance_member_restricted"

    path = "/api/v1/client/finance/group-penalties"
    own_payment = f"{path}/{assignments[member_id]}/pay"
    with monkeypatch.context() as hosted:
        hosted_settings = application.get_settings().model_copy(
            update={"environment": "staging", "database_url": None}
        )
        hosted.setattr(application, "get_settings", lambda: hosted_settings)
        rejected = setup.client.post(own_payment, headers=headers, json=body)
    assert rejected.status_code == 503, rejected.text
    denied_other = setup.client.post(
        f"{path}/{assignments[peer_id]}/pay",
        headers={**headers, "Idempotency-Key": token_urlsafe(24)},
        json=body,
    )
    assert denied_other.status_code == 404, denied_other.text
    paid = setup.client.post(own_payment, headers=headers, json=body)
    assert paid.status_code == 201, paid.text
    assert paid.json()["amount_minor"] == "10000"
    assert setup.client.post(own_payment, headers=headers, json=body).json() == paid.json()
    with Session(pg_engine) as session, session.begin():
        parent = None
        for kind in ("foundation", "branch", "cbo"):
            organization = Organization(
                kind=kind,
                name=f"Other penalty {kind}",
                parent_id=parent.id if parent is not None else None,
                parent_kind=parent.kind if parent is not None else None,
            )
            session.add(organization)
            session.flush()
            parent = organization
        assert parent is not None
        other_membership = Membership(
            user_id=member_id,
            cbo_id=parent.id,
            starts_at=datetime.now(UTC) - timedelta(minutes=1),
            state="active",
        )
        session.add(other_membership)
        session.flush()
        client_session = session.scalars(
            select(IdentitySession).where(
                IdentitySession.user_id == member_id, IdentitySession.audience == "client"
            )
        ).one()
        client_session.membership_id = other_membership.id

    denied_replay = setup.client.post(own_payment, headers=headers, json=body)
    assert denied_replay.status_code == 403, denied_replay.text
    assert denied_replay.json()["error"]["code"] == "finance_group_penalty_scope_denied"
    with Session(pg_engine) as session:
        balance = session.get(FinanceWalletBalance, wallet_id)
        assert balance is not None and balance.posted_minor == 15_000


@pytest.mark.postgres
def test_payment_credits_exact_group_general_funds_once_and_denies_other_member(pg_engine) -> None:
    from uvse_api.api.journeys.finance_group_penalties import run_group_penalty_assessments
    from uvse_api.api.journeys.finance_group_penalty_payments import pay_group_penalty
    from uvse_api.api.journeys.transport import JourneyError
    from uvse_api.domains.finance.contributions.models import FinanceGroupPenaltyPayment
    from uvse_api.domains.finance.policies.debit_limits import authorize_wallet_debit
    from uvse_api.domains.finance.policies.models import FinanceDebitLimitPolicy
    from uvse_api.domains.finance.wallets.models import FinanceWallet, FinanceWalletBalance
    from uvse_api.domains.organizations.contracts import MembershipSnapshot

    group_id, enrolled_members, _ = _enrolled_fixture(
        pg_engine, payments_posted_after_deadline=True
    )
    assert run_group_penalty_assessments(pg_engine, limit=10) == 2
    assessment_id, member_id = enrolled_members[1]
    other_id = enrolled_members[0][1]
    with Session(pg_engine) as session, session.begin():
        group = SqlOrganizationAuthority(session).scope(group_id)
        assert group is not None
        membership = Membership(
            user_id=member_id,
            cbo_id=group.ancestry[1],
            group_id=group_id,
            group_parent_id=group.ancestry[1],
            starts_at=datetime.now(UTC) - timedelta(days=7),
            state="active",
        )
        session.add(membership)
        session.flush()
        member = MembershipSnapshot(membership.id, member_id, group.ancestry[1], group_id, group)
        other = MembershipSnapshot(uuid4(), other_id, group.ancestry[1], group_id, group)
        source = ensure_personal_wallet(session, identity_id=member_id)
        source_id = source.id
        cash = ensure_account(
            session,
            code="test:penalty:cash",
            name="Penalty fixture cash",
            account_type="asset",
            normal_side="debit",
        )
        audit = append_audit(
            session,
            actor_type="system",
            action="finance.test.penalty_wallet_seed",
            resource_type="finance_wallet",
            resource_id=source.id,
            request_id=uuid4(),
            outcome="success",
        )
        now = datetime.now(UTC)
        session.add(
            FinanceDebitLimitPolicy(
                version=1,
                time_zone="Africa/Nairobi",
                member_transaction_minor=25_000,
                # This member already posted 25,000 of MGR principal today.
                member_daily_minor=35_000,
                member_monthly_minor=35_000,
                organization_transaction_minor=300_000,
                organization_daily_minor=300_000,
                organization_monthly_minor=300_000,
                created_at=now,
                published_at=now,
                created_audit_id=audit.id,
                published_audit_id=audit.id,
            )
        )
        post_journal(
            session,
            source_type="test.penalty.wallet_seed",
            source_id=source_id,
            audit_record_id=audit.id,
            lines=(
                JournalLine(cash, "debit", 15_000),
                JournalLine(source.ledger_account_id, "credit", 15_000),
            ),
        )
        with pytest.raises(JourneyError, match="finance_group_penalty_assessment_unavailable"):
            pay_group_penalty(
                session,
                assessment_id=assessment_id,
                membership=other,
                request_id=uuid4(),
                environment="test",
            )
        with pytest.raises(JourneyError, match="finance_group_penalty_payment_unavailable"):
            pay_group_penalty(
                session,
                assessment_id=assessment_id,
                membership=member,
                request_id=uuid4(),
                environment="production",
            )

    def pay(_worker: int):
        with Session(pg_engine) as session, session.begin():
            _, payment = pay_group_penalty(
                session,
                assessment_id=assessment_id,
                membership=member,
                request_id=uuid4(),
                environment="test",
            )
            return payment.journal_batch_id

    with ThreadPoolExecutor(max_workers=2) as pool:
        journals = list(pool.map(pay, range(2)))
    assert journals[0] == journals[1]
    with Session(pg_engine) as session:
        receipt = session.scalars(select(FinanceGroupPenaltyPayment)).one()
        assert receipt.amount_minor == 10_000
        assert receipt.source_wallet_id == source_id
        group_wallet = session.get(FinanceWallet, receipt.destination_wallet_id)
        assert group_wallet is not None and group_wallet.organization_id == group_id
        assert group_wallet.purpose == "general"
        source_balance = session.get(FinanceWalletBalance, source_id)
        group_balance = session.get(FinanceWalletBalance, group_wallet.id)
        assert source_balance is not None and source_balance.posted_minor == 5_000
        assert group_balance is not None and group_balance.posted_minor == 10_000
        assert session.scalar(select(func.count()).select_from(FinanceJournalBatch)) == 6

        paying_wallet = session.get(FinanceWallet, source_id)
        assert paying_wallet is not None
        with pytest.raises(ValueError, match="finance_debit_daily_limit_exceeded"):
            authorize_wallet_debit(
                session, source=paying_wallet, total_debit_minor=1, environment="test"
            )
