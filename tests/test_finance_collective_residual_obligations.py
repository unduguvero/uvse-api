"""Preserve payer obligations from approved collective cancellation through exact settlement."""

from uuid import UUID, uuid4

import pytest
from sqlalchemy import Engine, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from test_finance_collective_goal_installments import _approve_business_plan, _propose
from test_finance_collective_goal_plans import Member, _key
from test_finance_collective_installment_settlement import FundedGoal, _funded_goal, _installment
from test_finance_lending_api import _add_recent_totp_proof
from test_signup_http import (
    Setup,
    _fund_synthetic_personal_wallet,
    _prepare_synthetic_goal_payment,
    kyc_reviewer,
)
from test_signup_http import setup as setup

from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.contribution_programs.models import (
    ContributionCycle,
    ContributionCycleParticipation,
    ContributionParticipation,
)
from uvse_api.domains.finance.contribution_programs.service import (
    group_membership_has_open_commitments,
)
from uvse_api.domains.finance.member_exit.models import (
    MEMBER_EXIT_RESOURCE,
    MemberExitCase,
    MemberExitReview,
)
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.organizations.models import AdminAssignment, Membership, Organization
from uvse_api.domains.organizations.transfer_models import MembershipTransfer

_EXIT = "/api/v1/client/finance/exit-requests"
_MOVE = "/api/v1/client/community/membership-transfers"


def _pay(setup: Setup, engine: Engine, funded: FundedGoal, member: Member, amount: int) -> None:
    headers, payer_id, _ = member
    _prepare_synthetic_goal_payment(engine, headers, payer_id)
    with Session(engine) as session, session.begin():
        _fund_synthetic_personal_wallet(session, identity_id=payer_id, amount_minor=amount)
        participant = ContributionParticipation(
            program_id=funded.case.goal_id,
            target_type="member",
            identity_id=payer_id,
            state="approved",
            assigned_minor=amount,
        )
        session.add(participant)
        session.flush()
        participation_id = participant.id
        session.add(
            ContributionCycleParticipation(
                cycle_id=funded.cycle_id,
                participation_id=participation_id,
                assigned_minor=amount,
                state="enrolled",
            )
        )
    paid = setup.client.post(
        f"/api/v1/client/grow/contribution-cycles/{funded.cycle_id}/payments",
        headers=_key(headers),
        json={
            "participation_id": str(participation_id),
            "amount_minor": str(amount),
            "wallet_pin": "123456",
        },
    )
    assert paid.status_code == 201, paid.text


def _blocker(session: Session, member_id: UUID) -> bool:
    return (
        session.execute(
            text("SELECT uvse_member_has_collective_residual(:member_id)"), {"member_id": member_id}
        ).scalar_one()
        is True
    )


def _reject_falsely_clear_exit(engine: Engine, exit_id: UUID, branch_assignment_id: UUID) -> None:
    with Session(engine) as session, session.begin():
        case = session.get_one(MemberExitCase, exit_id)
        grant = session.get_one(AdminAssignment, branch_assignment_id)
        login = session.scalars(
            select(IdentitySession).where(IdentitySession.assignment_id == grant.id)
        ).one()
        digest = session.execute(
            text("SELECT uvse_member_exit_checklist_digest(:case_id, :nonce, 1, ARRAY[]::text[])"),
            {"case_id": case.id, "nonce": case.checklist_nonce},
        ).scalar_one()
        audit = append_audit(
            session,
            actor_type="user",
            actor_id=grant.user_id,
            action="finance.member_exit.reviewed",
            resource_type=MEMBER_EXIT_RESOURCE,
            resource_id=case.id,
            request_id=uuid4(),
            outcome="success",
            details={"state": "reviewed_clear", "terms_sha256": f"sha256:{digest}"},
        )
        with (
            pytest.raises(
                IntegrityError, match="Exit review must retain the pending collective refund"
            ),
            session.begin_nested(),
        ):
            session.add(
                MemberExitReview(
                    case_id=exit_id,
                    number=1,
                    outcome="reviewed_clear",
                    blockers=[],
                    checklist_sha256=digest,
                    actor_id=grant.user_id,
                    assignment_id=grant.id,
                    session_id=login.id,
                    audit_id=audit.id,
                    decided_at=session.execute(text("SELECT clock_timestamp()")).scalar_one(),
                )
            )
            session.flush()


@pytest.mark.postgres
def test_held_collective_residual_blocks_member_move_and_exit_before_proposal(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    funded = _funded_goal(setup, pg_engine, monkeypatch, kind="group")
    case = funded.case
    member_headers, member_id, membership_id = case.linked
    # The nonexecutive payer has a positive share. A verified one-cent contributor
    # rounds to zero. The beneficiary's authority does not determine who can be paid.
    _pay(setup, pg_engine, funded, case.linked, 20_000)
    _pay(setup, pg_engine, funded, case.beneficiary, 1)
    _add_recent_totp_proof(pg_engine, case.reviewer)
    plan = _propose(setup, case)
    _approve_business_plan(setup, case, plan)
    settle_path, installment_terms, review_path, review = _installment(setup, funded, plan, 60_001)
    approved = setup.client.post(review_path, headers=_key(case.reviewer), json=review)
    assert approved.status_code == 200, approved.text
    paid = setup.client.post(settle_path, headers=_key(case.reviewer), json=installment_terms)
    assert paid.status_code == 200, paid.text
    with Session(pg_engine) as session:
        version = session.get_one(ContributionCycle, funded.cycle_id).version
        assert not _blocker(session, member_id)

    ended = setup.client.post(
        f"/api/v1/client/grow/contribution-cycles/{funded.cycle_id}/closeout",
        headers=_key(case.proposer[0]),
        json={
            "request_type": "end",
            "expected_cycle_version": version,
            "reason": "Close synthetic goal after the approved installment",
        },
    )
    assert ended.status_code == 201, ended.text
    closeout_id = ended.json()["closeout_id"]
    closeout_path = f"/api/v1/admin/grow/contribution-closeouts/{closeout_id}/decision"
    closeout_key = _key(case.reviewer)
    closeout = {"decision": "approve", "expected_cycle_version": ended.json()["cycle_version"]}
    with Session(pg_engine) as writer, writer.begin():
        writer.execute(
            text("SELECT id FROM uvse_identity WHERE id = :member_id FOR UPDATE"),
            {"member_id": member_id},
        )
        competing = setup.client.post(closeout_path, headers=closeout_key, json=closeout)
        assert competing.status_code in {409, 503}, competing.text
        assert writer.get_one(ContributionCycle, funded.cycle_id).state == "end_requested"
    held = setup.client.post(closeout_path, headers=closeout_key, json=closeout)
    assert held.status_code == 200, held.text
    assert held.json()["resolution_type"] == "residual_review"

    with Session(pg_engine) as session, session.begin():
        assert _blocker(session, member_id)
        assert _blocker(session, case.proposer[1])
        assert not _blocker(session, case.beneficiary[1])
        assert not _blocker(session, case.outsider[1])
        assert group_membership_has_open_commitments(
            session,
            membership_id=membership_id,
            member_user_id=member_id,
            group_id=setup.group_id,
        )
        with session.begin_nested() as restored:
            session.get_one(ContributionCycle, funded.cycle_id).state = "cancelled"
            session.flush()
            assert _blocker(session, member_id)
            restored.rollback()
        destination = Organization(
            kind="cbo",
            parent_kind="branch",
            parent_id=setup.branch_id,
            name="Collective residual movement destination",
        )
        destination_group = Organization(
            kind="group",
            parent_kind="cbo",
            parent_id=setup.cbo_id,
            name="Collective residual movement destination Group",
        )
        session.add_all((destination, destination_group))
        session.flush()
        destination_id = destination.id
        with (
            pytest.raises(
                IntegrityError, match="Membership transfer has a pending collective refund"
            ),
            session.begin_nested(),
        ):
            session.get_one(Membership, membership_id).group_id = destination_group.id
            session.flush()

    opened = setup.client.post(
        _EXIT,
        headers=_key(member_headers),
        json={"expected_membership_version": 1, "confirm_voluntary_exit": True},
    )
    assert opened.status_code == 201, opened.text
    exit_id = UUID(opened.json()["case_id"])
    owner_exit_path = f"{_EXIT}/{exit_id}"
    status = setup.client.get(owner_exit_path, headers=member_headers)
    assert status.status_code == 200, status.text
    assert "collective_commitments" in status.json()["current_blockers"]
    branch_review, assignment_id = kyc_reviewer(
        pg_engine, role="branch_admin", organization_id=setup.branch_id, kind="branch"
    )
    assert assignment_id is not None
    _add_recent_totp_proof(pg_engine, branch_review)
    _reject_falsely_clear_exit(pg_engine, exit_id, assignment_id)

    move = setup.client.post(
        _MOVE,
        headers=_key(member_headers),
        json={
            "destination_cbo_id": str(destination_id),
            "expected_source_version": 1,
            "confirm_existing_ownership": True,
        },
    )
    assert move.status_code == 201, move.text
    move_id = UUID(move.json()["transfer_id"])
    source_reviewer, _ = kyc_reviewer(
        pg_engine, role="cbo_admin", organization_id=setup.cbo_id, kind="cbo"
    )
    _add_recent_totp_proof(pg_engine, source_reviewer)
    review_path = f"/api/v1/admin/community/membership-transfers/{move_id}/review"
    review = {"terms_sha256": move.json()["terms_sha256"], "decision": "approved"}
    denied = setup.client.post(review_path, headers=source_reviewer, json=review)
    assert denied.status_code == 409, denied.text
    assert denied.json()["error"]["code"] == "membership_transfer_collective_commitments_pending"
    with Session(pg_engine) as session, session.begin():
        with (
            pytest.raises(
                IntegrityError, match="Membership transfer has a pending collective refund"
            ),
            session.begin_nested(),
        ):
            session.get_one(MembershipTransfer, move_id).state = "approved"
            session.flush()

    client = f"/api/v1/client/grow/collective-goals/{case.goal_id}/residual-refunds/{closeout_id}"
    proposal = setup.client.post(
        client,
        headers=_key(case.proposer[0]),
        json={"expected_cycle_version": held.json()["cycle_version"]},
    )
    assert proposal.status_code == 200, proposal.text
    terms = {"terms_digest": proposal.json()["terms_digest"]}
    for person, office in (
        (case.alternate, "chairperson"),
        (case.secretary, "secretary"),
        (case.second_alternate, "treasurer"),
    ):
        vote = setup.client.post(
            f"{client}/votes", headers=_key(person[0]), json={**terms, "office": office}
        )
        assert vote.status_code == 200, vote.text
    settlement = setup.client.post(
        f"{client.replace('/client/', '/admin/')}/settlement",
        headers=_key(case.reviewer),
        json=terms,
    )
    assert settlement.status_code == 200 and settlement.json()["refund_count"] == 2, settlement.text
    with Session(pg_engine) as session:
        assert not _blocker(session, member_id)
        assert not _blocker(session, case.proposer[1])
        assert not group_membership_has_open_commitments(
            session,
            membership_id=membership_id,
            member_user_id=member_id,
            group_id=setup.group_id,
        )
    resumed = setup.client.post(review_path, headers=source_reviewer, json=review)
    assert resumed.status_code == 200, resumed.text
    assert resumed.json()["approved_sides"] == ["source"]
    cancel = setup.client.post(
        f"{_MOVE}/{move_id}/cancel",
        headers=_key(member_headers),
        json={"terms_sha256": move.json()["terms_sha256"]},
    )
    assert cancel.status_code == 200, cancel.text
    status = setup.client.get(owner_exit_path, headers=member_headers)
    assert status.status_code == 200, status.text
    assert "collective_commitments" not in status.json()["current_blockers"]
    assert "personal_wallet_balance" in status.json()["current_blockers"]
