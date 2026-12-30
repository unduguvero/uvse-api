"""Exercise a member exit against a genuinely settled synthetic roster."""

from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import pytest
from sqlalchemy import Engine, func, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session
from test_finance_fixed_deposits import _publish_kyc_requirement
from test_finance_lending_api import _add_recent_totp_proof
from test_merry_go_round_enrollment import _key, _seed_rotation
from test_signup_http import (
    Setup,
    _fund_synthetic_personal_wallet,
    _seed_contribution_client_member,
    kyc_reviewer,
)
from test_signup_http import setup as setup

from uvse_api.api.journeys.finance_contribution_recurrence import prepare_recurring_cycles
from uvse_api.api.journeys.finance_group_penalties import materialize_group_penalty_assessments
from uvse_api.api.journeys.finance_merry_go_round_enrollment_service import (
    has_other_active_rotation,
)
from uvse_api.api.journeys.finance_merry_go_round_payout_worker import (
    dispatch_merry_go_round_payout_jobs,
)
from uvse_api.domains.finance.contribution_programs.models import (
    ContributionCycle,
    ContributionCycleParticipation,
    ContributionParticipation,
    ContributionPayout,
    ContributionProgram,
)
from uvse_api.domains.finance.contribution_programs.service import post_contribution_payment
from uvse_api.domains.finance.contributions.models import FinanceGroupPenaltyAssessment
from uvse_api.domains.finance.merry_go_round.models import (
    MerryGoRoundRecipient,
    MerryGoRoundRound,
    MerryGoRoundVoluntaryExit,
)
from uvse_api.domains.finance.wallets.models import FinanceWallet, FinanceWalletBalance
from uvse_api.domains.notifications.inbox.models import NotificationInboxItem
from uvse_api.domains.organizations.models import AdminAssignment, ExecutiveAppointment, Membership
from uvse_api.domains.organizations.service import SqlOrganizationAuthority

type Member = tuple[dict[str, str], UUID, UUID]


def _waive_exit_penalty(
    setup: Setup,
    engine: Engine,
    *,
    group_leader_assignment: UUID,
    beneficiary_id: UUID,
    proposer: Member,
    substitute: Member,
) -> None:
    secretary, treasurer = (
        _seed_contribution_client_member(
            setup, engine, group_id=setup.group_id, email=f"mgr-exit-{office}@example.com"
        )
        for office in ("secretary", "treasurer")
    )
    for headers, _, _ in (proposer, substitute, secretary, treasurer):
        _add_recent_totp_proof(engine, headers)
    with Session(engine) as session, session.begin():
        group_leader = session.get(AdminAssignment, group_leader_assignment)
        assert group_leader is not None
        for office, (_, actor_id, membership_id) in zip(
            ("chairperson", "secretary", "treasurer"), (proposer, secretary, treasurer), strict=True
        ):
            session.add(
                ExecutiveAppointment(
                    membership_id=membership_id,
                    member_user_id=actor_id,
                    organization_id=setup.group_id,
                    organization_kind="group",
                    office=office,
                    state="active",
                    appointed_by=group_leader.user_id,
                )
            )
        assessment = session.scalars(
            select(FinanceGroupPenaltyAssessment).where(
                FinanceGroupPenaltyAssessment.group_id == setup.group_id,
                FinanceGroupPenaltyAssessment.member_id == beneficiary_id,
            )
        ).one()
        assessment_id = assessment.cycle_participation_id
        amount_minor = assessment.amount_minor

    path = f"/api/v1/client/finance/groups/{setup.group_id}/penalty-waivers"
    case = setup.client.post(
        path,
        headers=_key(proposer[0]),
        json={
            "assessment_id": str(assessment_id),
            "expected_amount_minor": amount_minor,
            "reason": "Synthetic exception approved before the member leaves the rotation",
        },
    )
    assert case.status_code == 201, case.text
    for office, (headers, _, _) in (
        ("chairperson", substitute),
        ("secretary", secretary),
        ("treasurer", treasurer),
    ):
        decision = setup.client.post(
            f"{path}/{case.json()['case_id']}/approve",
            headers=_key(headers),
            json={"office": office, "approve": True, "terms_digest": case.json()["terms_digest"]},
        )
        assert decision.status_code == 200, decision.text
    assert decision.json()["state"] == "waived"


def _fund_turn(pg_engine: Engine, cycle_id: UUID, *, roster_size: int) -> None:
    with Session(pg_engine) as session, session.begin():
        participants = session.scalars(
            select(ContributionParticipation)
            .join(ContributionCycleParticipation)
            .where(ContributionCycleParticipation.cycle_id == cycle_id)
            .order_by(ContributionParticipation.id)
        ).all()
        assert len(participants) == roster_size
        authority = SqlOrganizationAuthority(session)
        for participant in participants:
            assert participant.identity_id is not None
            wallet_id = _fund_synthetic_personal_wallet(
                session, identity_id=participant.identity_id, amount_minor=50_000
            )
            post_contribution_payment(
                session,
                payer_identity_id=participant.identity_id,
                source_wallet_id=wallet_id,
                participation_id=participant.id,
                cycle_id=cycle_id,
                amount_minor=50_000,
                idempotency_key=uuid4(),
                request_id=uuid4(),
                authority=authority,
            )


def _settle_funded_turn(
    pg_engine: Engine, setup: Setup, cycle_id: UUID, *, turn_number: int, roster_size: int
) -> UUID:
    assert (
        dispatch_merry_go_round_payout_jobs(
            pg_engine, setup.crypto, worker_id=f"test.mgr.voluntary-exit-{turn_number}"
        )
        == 1
    )
    with Session(pg_engine) as session:
        payout = session.scalars(
            select(ContributionPayout).where(ContributionPayout.cycle_id == cycle_id)
        ).one()
        assert payout.state == "posted"
        assert payout.amount_minor == 12_500 * roster_size
        assert payout.journal_batch_id is not None
        assert payout.destination_wallet_id is not None
        return payout.destination_wallet_id


def _open_seeded_collection(
    pg_engine: Engine, first_cycle_id: UUID, pending_payout_id: UUID
) -> None:
    """Reuse the seeded roster and replace its synthetic pending payout with collection."""
    with Session(pg_engine) as session, session.begin():
        pending_payout = session.get(ContributionPayout, pending_payout_id)
        first_cycle = session.get(ContributionCycle, first_cycle_id)
        first_turn = session.scalars(
            select(MerryGoRoundRound).where(MerryGoRoundRound.cycle_id == first_cycle_id)
        ).one()
        assert pending_payout is not None and first_cycle is not None
        session.delete(pending_payout)
        first_cycle.collected_minor = 0
        first_cycle.state = "active"
        first_turn.state = "collecting"


@pytest.mark.postgres
@pytest.mark.parametrize(("roster_size", "late_history"), [(2, False), (3, False), (2, True)])
def test_voluntary_exit_takes_effect_after_the_last_settled_turn(
    setup: Setup, pg_engine: Engine, roster_size: int, late_history: bool
) -> None:
    leader, assignment_id = kyc_reviewer(
        pg_engine,
        role="group_leader",
        organization_id=setup.group_id,
        kind="group",
        email="mgr-exit-leader@example.com",
    )
    members = [
        _seed_contribution_client_member(
            setup, pg_engine, group_id=setup.group_id, email=f"mgr-exit-{index}@example.com"
        )
        for index in range(roster_size)
    ]
    outsider_member = _seed_contribution_client_member(
        setup, pg_engine, group_id=setup.group_id, email="mgr-exit-outsider@example.com"
    )
    outsider, outsider_identity_id, outsider_membership_id = outsider_member
    departing, departing_identity_id, departing_membership_id = members[0]
    with Session(pg_engine) as session, session.begin():
        assignment = session.get(AdminAssignment, assignment_id)
        assert assignment is not None
        program_id, first_cycle_id, pending_payout_id = _seed_rotation(
            session,
            setup,
            [(identity_id, membership_id) for _, identity_id, membership_id in members],
            assignment.user_id,
            datetime.now(UTC),
        )
    exit_path = f"/api/v1/client/grow/merry-go-rounds/{program_id}/voluntary-exit"
    body = {"completed_rotation": 1}
    denied = setup.client.post(exit_path, headers=_key(outsider), json=body)
    assert denied.status_code == 404
    blocked = setup.client.post(exit_path, headers=_key(departing), json=body)
    assert blocked.status_code == 409
    assert blocked.json()["error"]["code"] == "merry_go_round_exit_unsettled_rotation"

    _open_seeded_collection(pg_engine, first_cycle_id, pending_payout_id)
    cycle_id = first_cycle_id
    for turn in range(1, roster_size + 1):
        if turn > 1:
            with Session(pg_engine) as session, session.begin():
                assert (
                    prepare_recurring_cycles(
                        session,
                        protector=setup.crypto,
                        now=datetime.now(UTC),
                        mgr_enrollment_enabled=True,
                    )
                    == 1
                )
                cycle, round_row = session.execute(
                    select(ContributionCycle, MerryGoRoundRound)
                    .join(MerryGoRoundRound, MerryGoRoundRound.cycle_id == ContributionCycle.id)
                    .where(
                        ContributionCycle.program_id == program_id,
                        ContributionCycle.cycle_number == turn,
                    )
                ).one()
                assert cycle.state == "enrolling" and round_row.state == "scheduled"
                cycle.state = "active"
                round_row.state = "collecting"
                cycle_id = cycle.id
        _fund_turn(pg_engine, cycle_id, roster_size=roster_size)
        _settle_funded_turn(pg_engine, setup, cycle_id, turn_number=turn, roster_size=roster_size)

    if late_history:
        # Move the synthetic first turn's historical deadline before its posted payments.
        # Both unassessed overdue exposure and a committed assessment must block exit.
        with Session(pg_engine) as session, session.begin():
            first_cycle = session.get(ContributionCycle, first_cycle_id)
            assert first_cycle is not None
            first_cycle.due_at = datetime.now(UTC) - timedelta(minutes=15)
        for assessment_run in (False, True):
            if assessment_run:
                with Session(pg_engine) as session, session.begin():
                    assert (
                        materialize_group_penalty_assessments(
                            session, now=datetime.now(UTC), limit=25
                        )
                        == roster_size
                    )
            denied = setup.client.post(exit_path, headers=_key(departing), json=body)
            assert denied.status_code == 409, denied.text
            assert denied.json()["error"]["code"] == "merry_go_round_exit_unsettled_penalty"
        assert assignment_id is not None
        _waive_exit_penalty(
            setup,
            pg_engine,
            group_leader_assignment=assignment_id,
            beneficiary_id=departing_identity_id,
            proposer=outsider_member,
            substitute=members[1],
        )

    exit_headers = _key(departing)
    accepted = setup.client.post(exit_path, headers=exit_headers, json=body)
    assert accepted.status_code == 200, accepted.text
    assert accepted.json()["effective_rotation"] == 2
    assert setup.client.post(exit_path, headers=exit_headers, json=body).json() == accepted.json()
    with Session(pg_engine) as session:
        exit_row = session.get(MerryGoRoundVoluntaryExit, UUID(accepted.json()["exit_id"]))
        program = session.get(ContributionProgram, program_id)
        assert exit_row is not None and program is not None and program.state == "paused"
        paused_revision = program.version
        for statement in (
            "UPDATE uvse_finance_merry_go_round_exit SET exited_at = clock_timestamp() WHERE id = :id",
            "DELETE FROM uvse_finance_merry_go_round_exit WHERE id = :id",
            "TRUNCATE uvse_finance_merry_go_round_exit",
        ):
            with (
                pytest.raises(DBAPIError, match="Merry-go-round exit history is immutable"),
                session.begin_nested(),
            ):
                session.execute(text(statement), {"id": exit_row.id})
        membership = session.get(Membership, departing_membership_id)
        assert membership is not None and membership.state == "active"
        assert not has_other_active_rotation(
            session, member_identity_ids=[departing_identity_id], program_id=uuid4()
        )
        assert has_other_active_rotation(
            session, member_identity_ids=[members[1][1]], program_id=uuid4()
        )

    with Session(pg_engine) as session, session.begin():
        assignment = session.get(AdminAssignment, assignment_id)
        assert assignment is not None
        another_program_id, _, _ = _seed_rotation(
            session,
            setup,
            [
                (departing_identity_id, departing_membership_id),
                (outsider_identity_id, outsider_membership_id),
            ],
            assignment.user_id,
            datetime.now(UTC),
        )
        assert another_program_id != program_id
        assert has_other_active_rotation(
            session, member_identity_ids=[departing_identity_id], program_id=program_id
        )

    restart = setup.client.post(
        f"/api/v1/admin/grow/merry-go-rounds/{program_id}/restart",
        headers=_key(leader),
        json={"expected_program_version": paused_revision},
    )
    assert restart.status_code == 200, restart.text
    with Session(pg_engine) as session, session.begin():
        restart_notices = set(
            session.scalars(
                select(NotificationInboxItem.recipient_id).where(
                    NotificationInboxItem.resource_id == program_id,
                    NotificationInboxItem.notice_kind
                    == "finance.contribution.merry_go_round_restarted",
                )
            )
        )
        assert restart_notices == {identity_id for _, identity_id, _ in members[1:]}
        other = session.get(ContributionProgram, another_program_id)
        assert other is not None
        other.state = "paused"
        prepared = prepare_recurring_cycles(
            session, protector=setup.crypto, now=datetime.now(UTC), mgr_enrollment_enabled=True
        )
        program = session.get(ContributionProgram, program_id)
        assert program is not None
        next_ids = set(
            session.scalars(
                select(MerryGoRoundRecipient.identity_id).where(
                    MerryGoRoundRecipient.program_id == program_id,
                    MerryGoRoundRecipient.rotation_number == 2,
                )
            )
        )
        following_cycle_id = None
        if roster_size == 2:
            assert prepared == 0 and program.state == "completed" and not next_ids
        else:
            assert prepared == 1 and program.state == "active"
            assert next_ids == {identity_id for _, identity_id, _ in members[1:]}
            cycle, following_turn = session.execute(
                select(ContributionCycle, MerryGoRoundRound)
                .join(MerryGoRoundRound, MerryGoRoundRound.cycle_id == ContributionCycle.id)
                .where(
                    ContributionCycle.program_id == program_id,
                    ContributionCycle.cycle_number == roster_size + 1,
                )
            ).one()
            cycle.state = "active"
            following_turn.state = "collecting"
            following_cycle_id = cycle.id
        assert (
            session.scalar(
                select(func.count())
                .select_from(ContributionPayout)
                .join(ContributionCycle)
                .where(
                    ContributionCycle.program_id == program_id, ContributionPayout.state == "posted"
                )
            )
            == roster_size
        )

    if following_cycle_id is not None:
        _fund_turn(pg_engine, following_cycle_id, roster_size=roster_size - 1)
        _settle_funded_turn(
            pg_engine,
            setup,
            following_cycle_id,
            turn_number=roster_size + 1,
            roster_size=roster_size - 1,
        )
        with Session(pg_engine) as session:
            notified = set(
                session.scalars(
                    select(NotificationInboxItem.recipient_id).where(
                        NotificationInboxItem.resource_id == following_cycle_id,
                        NotificationInboxItem.notice_kind
                        == "finance.contribution.merry_go_round.cycle_completed",
                    )
                )
            )
            assert notified == {identity_id for _, identity_id, _ in members[1:]}

    current = setup.client.get(
        f"/api/v1/client/grow/merry-go-rounds/{program_id}", headers=departing
    )
    assert current.status_code == 200, current.text
    for field in (
        "cycle_number",
        "recipient_membership_id",
        "target_minor",
        "collected_minor",
        "assigned_minor",
        "remaining_minor",
    ):
        assert current.json()[field] is None
    discovery = setup.client.get("/api/v1/client/grow/contribution-programs", headers=departing)
    assert discovery.status_code == 200, discovery.text
    previous = next(
        row for row in discovery.json()["items"] if row["program_id"] == str(program_id)
    )
    for field in ("cycle_id", "participation_id", "assigned_minor", "cycle_assigned_minor"):
        assert previous[field] is None
    assert previous["can_request_extension"] is False

    history = setup.client.get(
        f"/api/v1/client/grow/merry-go-rounds/{program_id}/cycles", headers=departing
    )
    assert history.status_code == 200, history.text
    assert len(history.json()["items"]) == roster_size


@pytest.mark.postgres
def test_existing_mgr_payout_credits_restricted_recipient_without_relaxing_restrictions(
    setup: Setup, pg_engine: Engine
) -> None:
    _, assignment_id = kyc_reviewer(
        pg_engine, role="group_leader", organization_id=setup.group_id, kind="group"
    )
    members = [
        _seed_contribution_client_member(
            setup,
            pg_engine,
            group_id=setup.group_id,
            email=f"mgr-payout-restriction-{index}@example.com",
        )
        for index in range(2)
    ]
    headers, recipient_id, _ = members[0]
    clock = datetime.now(UTC)
    with Session(pg_engine) as session, session.begin():
        assignment = session.get(AdminAssignment, assignment_id)
        assert assignment is not None
        _, cycle_id, pending_payout_id = _seed_rotation(
            session,
            setup,
            [(identity_id, membership_id) for _, identity_id, membership_id in members],
            assignment.user_id,
            clock,
        )
    _open_seeded_collection(pg_engine, cycle_id, pending_payout_id)
    _fund_turn(pg_engine, cycle_id, roster_size=2)
    with Session(pg_engine) as session, session.begin():
        _publish_kyc_requirement(
            session,
            setup,
            published_at=clock - timedelta(days=2),
            notice_effective_at=clock - timedelta(days=1),
        )

    path = "/api/v1/client/finance/eligibility"
    eligibility = setup.client.get(path, headers=headers)
    assert eligibility.status_code == 200 and eligibility.json()["restricted"] is True
    wallet_id = _settle_funded_turn(pg_engine, setup, cycle_id, turn_number=1, roster_size=2)
    with Session(pg_engine) as session:
        wallet = session.get(FinanceWallet, wallet_id)
        balance = session.get(FinanceWalletBalance, wallet_id)
        assert wallet is not None and wallet.identity_id == recipient_id
        assert balance is not None and balance.posted_minor == 25_000

    eligibility_after = setup.client.get(path, headers=headers)
    assert eligibility_after.status_code == 200 and eligibility_after.json()["restricted"] is True
