"""Disposable PostgreSQL proof for the governed cancellation and inverse ledger."""

from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from secrets import token_urlsafe
from time import monotonic, sleep
from uuid import UUID, uuid4

import pytest
from sqlalchemy import Engine, func, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from test_signup_http import (
    Setup,
    _fund_synthetic_personal_wallet,
    _seed_contribution_client_member,
    kyc_reviewer,
)
from test_signup_http import setup as setup

from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.contribution_programs.models import (
    ContributionCycle,
    ContributionCycleParticipation,
    ContributionParticipation,
    ContributionPaymentAllocation,
    ContributionPayout,
    ContributionProgram,
    ContributionRefund,
    MerryGoRoundObligationAllocation,
)
from uvse_api.domains.finance.contribution_programs.service import (
    auto_post_merry_go_round_payout,
    ensure_branch_escrow,
    post_contribution_payment,
    reconcile_contribution_cycle,
)
from uvse_api.domains.finance.ledger.models import FinanceAccount, FinanceJournalBatch
from uvse_api.domains.finance.ledger.service import JournalLine, ensure_account, post_journal
from uvse_api.domains.finance.merry_go_round.models import MerryGoRoundRecipient, MerryGoRoundRound
from uvse_api.domains.finance.merry_go_round.reversal_models import (
    MerryGoRoundAllocationReversal,
    MerryGoRoundReversalApproval,
    MerryGoRoundReversalCase,
)
from uvse_api.domains.finance.share_capital.service import (
    read_member_share_capital_history,
    read_share_capital_aggregate,
)
from uvse_api.domains.finance.wallets.models import FinanceWallet, FinanceWalletBalance
from uvse_api.domains.iam.persons.models import (
    IdentityLinkRequest,
    IdentityPersonEvent,
    VerifiedPerson,
)
from uvse_api.domains.iam.persons.service import SqlPersonLinkAuthority
from uvse_api.domains.organizations.contracts import OrganizationKind, ScopedRole
from uvse_api.domains.organizations.models import AdminAssignment
from uvse_api.domains.organizations.service import SqlOrganizationAuthority

ASSIGNMENT_MINOR = 10_003


def _key(headers: dict[str, str]) -> dict[str, str]:
    return {**headers, "Idempotency-Key": token_urlsafe(24)}


def _funded_turn(
    setup: Setup, engine: Engine, *, complete: bool
) -> tuple[UUID, list[UUID], list[UUID]]:
    participants = [
        _seed_contribution_client_member(
            setup, engine, email=f"reversal-member-{index}@example.test", group_id=setup.group_id
        )
        for index in range(2)
    ]
    _, reviewer_assignment_id = kyc_reviewer(
        engine, role="group_leader", organization_id=setup.group_id, kind="group"
    )
    now = datetime.now(UTC) - timedelta(seconds=1)
    with Session(engine) as session, session.begin():
        authority = SqlOrganizationAuthority(session)
        assert reviewer_assignment_id is not None
        reviewer = authority.assignments_for_scope(
            setup.group_id, ScopedRole.GROUP_LEADER, now=datetime.now(UTC)
        )
        reviewer_id = next(row.user_id for row in reviewer if row.id == reviewer_assignment_id)
        escrow = ensure_branch_escrow(
            session, authority=authority, branch_organization_id=setup.branch_id
        )
        member_ids = [actor for _, actor, _ in participants]
        program = ContributionProgram(
            owner_type="organization",
            owner_organization_id=setup.group_id,
            scope_organization_id=setup.group_id,
            initiator_identity_id=member_ids[0],
            program_type="merry_go_round",
            funding_mode="rotation",
            title="Sandbox MGR reversal",
            beneficiary_type="member",
            beneficiary_identity_id=member_ids[0],
            recurrence="weekly",
            proposed_target_minor=2 * ASSIGNMENT_MINOR,
            proposed_due_at=now + timedelta(days=7),
            state="proposed",
            approved_by=reviewer_id,
            approved_at=now,
        )
        session.add(program)
        session.flush()
        cycle = ContributionCycle(
            program_id=program.id,
            cycle_number=1,
            program_version=1,
            target_minor=2 * ASSIGNMENT_MINOR,
            state="active",
            escrow_account_id=escrow.id,
            starts_at=now,
            due_at=now + timedelta(days=7),
        )
        session.add(cycle)
        session.flush()
        participation_ids = []
        wallets = []
        recipient_ids = []
        for position, (_, identity_id, membership_id) in enumerate(participants, 1):
            participation = ContributionParticipation(
                program_id=program.id,
                target_type="member",
                identity_id=identity_id,
                state="approved",
                assigned_minor=ASSIGNMENT_MINOR,
                approved_by=reviewer_id,
                approved_at=now,
            )
            recipient = MerryGoRoundRecipient(
                program_id=program.id,
                position=position,
                membership_id=membership_id,
                identity_id=identity_id,
                approved_by=reviewer_id,
                approved_at=now,
            )
            session.add_all((participation, recipient))
            session.flush()
            participation_ids.append(participation.id)
            recipient_ids.append(recipient.id)
            session.add(
                ContributionCycleParticipation(
                    cycle_id=cycle.id,
                    participation_id=participation.id,
                    assigned_minor=ASSIGNMENT_MINOR,
                    state="enrolled",
                )
            )
            wallets.append(
                _fund_synthetic_personal_wallet(
                    session, identity_id=identity_id, amount_minor=ASSIGNMENT_MINOR
                )
            )
        program.state = "active"
        session.add(
            MerryGoRoundRound(
                program_id=program.id,
                cycle_id=cycle.id,
                round_number=1,
                recipient_id=recipient_ids[0],
                state="collecting",
            )
        )
        session.flush()
        for index, minor in (
            (0, 3),
            (0, ASSIGNMENT_MINOR - 3),
            (1, ASSIGNMENT_MINOR if complete else 107),
        ):
            post_contribution_payment(
                session,
                payer_identity_id=member_ids[index],
                source_wallet_id=wallets[index],
                participation_id=participation_ids[index],
                cycle_id=cycle.id,
                amount_minor=minor,
                idempotency_key=uuid4(),
                request_id=uuid4(),
                authority=authority,
            )
        return cycle.id, member_ids, wallets


def _unattributed_debit(session: Session, cycle_id: UUID) -> None:
    allocation = session.scalars(
        select(MerryGoRoundObligationAllocation)
        .where(MerryGoRoundObligationAllocation.cycle_id == cycle_id)
        .limit(1)
    ).one()
    counterparty = ensure_account(
        session,
        code="finance:test:reversal:pool",
        name="Synthetic counterparty",
        account_type="liability",
        normal_side="credit",
    )
    audit = append_audit(
        session,
        actor_type="system",
        action="finance.test.pool_adjustment",
        resource_type="test",
        request_id=uuid4(),
        outcome="success",
    )
    post_journal(
        session,
        source_type="test.reversal.pool_credit",
        source_id=uuid4(),
        audit_record_id=audit.id,
        lines=(
            JournalLine(counterparty, "debit", 100),
            JournalLine(allocation.cbo_savings_account_id, "credit", 100),
        ),
    )
    post_journal(
        session,
        source_type="test.reversal.pool_debit",
        source_id=uuid4(),
        audit_record_id=audit.id,
        lines=(
            JournalLine(allocation.cbo_savings_account_id, "debit", 1),
            JournalLine(counterparty, "credit", 1),
        ),
    )


def _seed_historical_shared_person(
    engine: Engine, opener_assignment_id: UUID, reviewer_assignment_id: UUID, client_id: UUID
) -> None:
    with Session(engine) as session, session.begin():
        person = VerifiedPerson(verification_method="manual_photo_id")
        session.add(person)
        session.flush()
        now = session.execute(select(func.clock_timestamp())).scalar_one()
        admin_ids = []
        for assignment_id in (opener_assignment_id, reviewer_assignment_id):
            admin_id = session.scalars(
                select(AdminAssignment.user_id).where(AdminAssignment.id == assignment_id)
            ).one()
            admin_ids.append(admin_id)
            audit = append_audit(
                session,
                actor_type="user",
                actor_id=admin_id,
                action="test.identity.history",
                resource_type="identity_link_request",
                request_id=uuid4(),
                outcome="success",
            )
            link = IdentityLinkRequest(
                kind="link",
                state="accepted",
                requester_id=client_id,
                target_id=admin_id,
                requester_audience="client",
                target_audience="admin",
                person_id=person.id,
                audit_record_id=audit.id,
                expires_at=now + timedelta(hours=1),
                accepted_at=now,
            )
            session.add(link)
            session.flush()
            session.add(
                IdentityPersonEvent(
                    person_id=person.id,
                    identity_id=admin_id,
                    request_id=link.id,
                    event_type="linked",
                    actor_id=admin_id,
                    audience="admin",
                    audit_record_id=audit.id,
                )
            )
        links = SqlPersonLinkAuthority(session)
        assert links.shared_person(*admin_ids) is None
        assert links.ever_shared_person(*admin_ids)


@pytest.mark.postgres
@pytest.mark.parametrize(
    ("scenario", "blocker"),
    [
        ("reversible", None),
        ("busy_then_reversible", None),
        ("unattributed_pool_debit", "unencumbered_balance_unproved"),
        ("posted_payout", "payout_already_issued"),
        ("held_payout", "existing_payout_review"),
        ("revoked_approval", "approval_authority_changed"),
    ],
)
def test_mgr_governed_reversal_is_exact_or_remains_pending(
    setup: Setup, pg_engine: Engine, scenario: str, blocker: str | None
) -> None:
    cycle_id, member_ids, wallets = _funded_turn(
        setup, pg_engine, complete=scenario in {"posted_payout", "held_payout"}
    )
    opener, opener_assignment_id = kyc_reviewer(
        pg_engine, role="group_leader", organization_id=setup.group_id, kind="group"
    )
    group, group_assignment_id = kyc_reviewer(
        pg_engine, role="group_leader", organization_id=setup.group_id, kind="group"
    )
    branch, _ = kyc_reviewer(
        pg_engine, role="branch_admin", organization_id=setup.branch_id, kind="branch"
    )
    outside, _ = kyc_reviewer(pg_engine, role="cbo_admin", organization_id=setup.cbo_id, kind="cbo")
    open_url = f"/api/v1/admin/grow/merry-go-round-cycles/{cycle_id}/reversal-cases"
    open_key = _key(opener)
    reason = {"reason_code": "approved_cancellation"}
    opened = setup.client.post(open_url, json=reason, headers=open_key)
    assert opened.status_code == 200, opened.text
    opening = opened.json()
    case_id = UUID(opening["case_id"])
    approval_data = {"snapshot_digest": opening["snapshot_digest"]}
    assert opening["state"] == "pending"
    assert setup.client.post(open_url, json=reason, headers=open_key).json() == opening
    url = f"/api/v1/admin/grow/merry-go-round-reversal-cases/{case_id}"
    assert setup.client.get(f"{url}/branch", headers=outside).status_code == 404
    denied = setup.client.post(f"{url}/approve/group", json=approval_data, headers=_key(opener))
    assert denied.status_code == 403
    assert denied.json()["error"]["code"] == "mgr_reversal_independent_approver_required"
    if scenario == "reversible":
        linked, linked_assignment_id = kyc_reviewer(
            pg_engine, role="group_leader", organization_id=setup.group_id, kind="group"
        )
        assert opener_assignment_id is not None and linked_assignment_id is not None
        _seed_historical_shared_person(
            pg_engine, opener_assignment_id, linked_assignment_id, member_ids[0]
        )
        denied = setup.client.post(f"{url}/approve/group", json=approval_data, headers=_key(linked))
        assert denied.status_code == 403
        assert denied.json()["error"]["code"] == "mgr_reversal_independent_approver_required"
    assert setup.client.get(f"{url}/group", headers=group).json()["approved_sides"] == []
    rejected = setup.client.post(
        f"{url}/approve/group", json={"snapshot_digest": "0" * 64}, headers=_key(group)
    )
    assert rejected.status_code == 409, rejected.text
    first = setup.client.post(f"{url}/approve/group", json=approval_data, headers=_key(group))
    assert first.status_code == 200, first.text
    assert first.json()["approved_sides"] == ["group"] and first.json()["state"] == "pending"
    with Session(pg_engine) as session, session.begin():
        assert session.scalar(select(func.count()).select_from(ContributionRefund)) == 0
        if scenario == "unattributed_pool_debit":
            _unattributed_debit(session, cycle_id)
        if scenario == "revoked_approval":
            assignment = session.get(AdminAssignment, group_assignment_id)
            assert assignment is not None
            assignment.state = "revoked"
            assignment.revoked_at = datetime.now(UTC)
        if scenario == "held_payout":
            wallet = session.get(FinanceWallet, wallets[0])
            assert wallet is not None
            wallet.state = "frozen"
        if scenario in {"posted_payout", "held_payout"}:
            auto_post_merry_go_round_payout(
                session,
                cycle_id=cycle_id,
                request_id=uuid4(),
                authority=SqlOrganizationAuthority(session),
                recipient_is_active=lambda *_args: True,
            )
    if scenario == "busy_then_reversible":
        with Session(pg_engine) as collector, collector.begin():
            allocation = collector.scalars(
                select(MerryGoRoundObligationAllocation).where(
                    MerryGoRoundObligationAllocation.cycle_id == cycle_id
                )
            ).one()
            collector.scalars(
                select(FinanceAccount)
                .where(FinanceAccount.id == allocation.cbo_savings_account_id)
                .with_for_update()
            ).one()
            busy = setup.client.post(
                f"{url}/approve/branch", json=approval_data, headers=_key(branch)
            )
            assert busy.status_code == 200, busy.text
            assert busy.json()["state"] == "pending"
            assert busy.json()["blocker"] == "financial_accounts_busy"
            assert busy.json()["approved_sides"] == ["branch", "group"]
            assert collector.scalar(select(func.count()).select_from(ContributionRefund)) == 0
    branch_key = _key(branch)
    completed = setup.client.post(f"{url}/approve/branch", json=approval_data, headers=branch_key)
    assert completed.status_code == 200, completed.text
    outcome = completed.json()
    assert outcome["approved_sides"] == ["branch", "group"]
    assert outcome["state"] == ("posted" if blocker is None else "pending"), outcome
    assert outcome["blocker"] == blocker
    assert setup.client.get(f"{url}/branch", headers=branch).json() == outcome
    assert (
        setup.client.post(f"{url}/approve/branch", json=approval_data, headers=branch_key).json()
        == outcome
    )

    with Session(pg_engine) as session, session.begin():
        payments = list(
            session.scalars(
                select(ContributionPaymentAllocation).where(
                    ContributionPaymentAllocation.cycle_id == cycle_id
                )
            )
        )
        assert len(payments) == 3
        inverse = session.scalars(
            select(MerryGoRoundAllocationReversal).where(
                MerryGoRoundAllocationReversal.case_id == case_id
            )
        ).all()
        assert session.scalar(select(func.count()).select_from(MerryGoRoundReversalApproval)) == 2
        refunds = {
            refund.payment_allocation_id: refund
            for refund in session.scalars(select(ContributionRefund))
        }
        if blocker is not None:
            assert not inverse and not refunds
            assert all(payment.refunded_minor == 0 for payment in payments)
            if scenario in {"posted_payout", "held_payout"}:
                expected_payout = "posted" if scenario == "posted_payout" else "held_for_review"
                assert session.scalars(select(ContributionPayout)).one().state == expected_payout
            return
        assert len(inverse) == 1
        assert session.get(FinanceJournalBatch, inverse[0].journal_batch_id) is not None
        for payment in payments:
            assert (
                payment.refunded_minor == payment.amount_minor == refunds[payment.id].amount_minor
            )
            assert refunds[payment.id].destination_wallet_id == payment.source_wallet_id
            assert refunds[payment.id].state == "posted"
        for wallet in wallets:
            assert (
                session.scalars(
                    select(FinanceWalletBalance.posted_minor).where(
                        FinanceWalletBalance.wallet_id == wallet
                    )
                ).one()
                == ASSIGNMENT_MINOR
            )
        assert (
            reconcile_contribution_cycle(
                session, cycle_id=cycle_id, authority=SqlOrganizationAuthority(session)
            )
            == 0
        )
        assert (
            read_share_capital_aggregate(
                session, organization_id=setup.branch_id, organization_kind=OrganizationKind.BRANCH
            ).total_capital_minor
            == 0
        )
        assert not read_member_share_capital_history(session, member_identity_id=member_ids[0])

        with (
            pytest.raises(IntegrityError, match="Invalid MGR reversal case"),
            session.begin_nested(),
        ):
            reversal = session.get(MerryGoRoundReversalCase, case_id)
            assert reversal is not None
            reversal.amount_minor += 1
            session.flush()
        with (
            pytest.raises(IntegrityError, match="MGR reversal history is immutable"),
            session.begin_nested(),
        ):
            session.delete(inverse[0])
            session.flush()

        payment = payments[0]
        refund = refunds[payment.id]
        for row in (payment, refund):
            with (
                pytest.raises(IntegrityError, match="Posted MGR reversal payment history"),
                session.begin_nested(),
            ):
                session.delete(row)
                session.flush()
        with (
            pytest.raises(IntegrityError, match="Posted MGR reversal payment history"),
            session.begin_nested(),
        ):
            payment.refunded_minor = 0
            session.flush()
        with (
            pytest.raises(IntegrityError, match="Posted MGR reversal payment history"),
            session.begin_nested(),
        ):
            refund.amount_minor += 1
            session.flush()
        with (
            pytest.raises(IntegrityError, match="Posted MGR reversal payment history"),
            session.begin_nested(),
        ):
            session.execute(text("TRUNCATE uvse_finance_contribution_refund CASCADE"))
        with (
            pytest.raises(IntegrityError, match="Posted MGR reversal payment history"),
            session.begin_nested(),
        ):
            session.execute(
                text(
                    "TRUNCATE uvse_finance_contribution_payment_allocation, "
                    "uvse_finance_contribution_refund, uvse_finance_mgr_wallet_mandate, "
                    "uvse_finance_mgr_recovery_attempt, uvse_finance_mgr_discipline_case, "
                    "uvse_finance_mgr_discipline_notice, uvse_finance_mgr_discipline_response, "
                    "uvse_finance_mgr_discipline_vote, uvse_finance_mgr_discipline_decision, "
                    "uvse_finance_mgr_savings_recovery_notice, uvse_finance_mgr_savings_recovery_mandate, "
                    "uvse_finance_mgr_savings_recovery_application CASCADE"
                )
            )


@pytest.mark.postgres
def test_mgr_reversal_rechecks_original_approval_expiring_during_assignment_lock(
    setup: Setup, pg_engine: Engine
) -> None:
    cycle_id, _, _ = _funded_turn(setup, pg_engine, complete=False)
    opener, _ = kyc_reviewer(
        pg_engine, role="group_leader", organization_id=setup.group_id, kind="group"
    )
    group, group_assignment_id = kyc_reviewer(
        pg_engine, role="group_leader", organization_id=setup.group_id, kind="group"
    )
    branch, _ = kyc_reviewer(
        pg_engine, role="branch_admin", organization_id=setup.branch_id, kind="branch"
    )
    opened = setup.client.post(
        f"/api/v1/admin/grow/merry-go-round-cycles/{cycle_id}/reversal-cases",
        json={"reason_code": "approved_cancellation"},
        headers=_key(opener),
    )
    assert opened.status_code == 200, opened.text
    opening = opened.json()
    approval_data = {"snapshot_digest": opening["snapshot_digest"]}
    url = f"/api/v1/admin/grow/merry-go-round-reversal-cases/{opening['case_id']}"
    first = setup.client.post(f"{url}/approve/group", json=approval_data, headers=_key(group))
    assert first.status_code == 200, first.text
    assert first.json()["approved_sides"] == ["group"]
    with Session(pg_engine) as session, session.begin():
        assignment = session.get(AdminAssignment, group_assignment_id)
        assert assignment is not None
        database_clock: datetime = session.execute(select(func.clock_timestamp())).scalar_one()
        expires_at = database_clock + timedelta(seconds=7)
        assignment.expires_at = expires_at

    with ThreadPoolExecutor(max_workers=1) as executor, pg_engine.connect() as holder:
        tx = holder.begin()
        try:
            holder_pid = holder.execute(select(func.pg_backend_pid())).scalar_one()
            holder.execute(
                select(AdminAssignment.id)
                .where(AdminAssignment.id == group_assignment_id)
                .with_for_update()
            ).scalar_one()
            pending = executor.submit(
                setup.client.post, f"{url}/approve/branch", json=approval_data, headers=_key(branch)
            )
            with pg_engine.connect() as monitor:
                timeout = monotonic() + 12
                observed_wait = False
                while monotonic() < timeout:
                    waiting, clock = monitor.execute(
                        text(
                            "SELECT EXISTS (SELECT 1 FROM pg_locks WHERE NOT granted "
                            "AND :holder = ANY(pg_blocking_pids(pid))), clock_timestamp()"
                        ),
                        {"holder": holder_pid},
                    ).one()
                    observed_wait |= waiting and clock < expires_at
                    if waiting and clock > expires_at:
                        break
                    assert not pending.done(), (
                        "Approval did not wait on the original assignment lock"
                    )
                    sleep(0.02)
                else:
                    pytest.fail("The approval did not wait through the database-clock expiry")
                assert observed_wait
        finally:
            tx.rollback()
        response = pending.result(timeout=10)

    assert response.status_code == 200, response.text
    assert response.json()["state"] == "pending"
    assert response.json()["blocker"] == "approval_authority_changed"
    assert response.json()["approved_sides"] == ["branch", "group"]
    with Session(pg_engine) as session:
        assert session.scalar(select(func.count()).select_from(ContributionRefund)) == 0
        assert session.scalar(select(func.count()).select_from(MerryGoRoundAllocationReversal)) == 0
