"""Voluntary exit review leaves custody and account access alone."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import timedelta
from hashlib import sha256
from secrets import token_urlsafe
from uuid import UUID, uuid4

import pytest
from sqlalchemy import Engine, func, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from test_finance_goal_exceptions import Goal
from test_finance_goal_exceptions import goal as goal
from test_finance_lending_api import _add_recent_totp_proof
from test_finance_lending_schema import _enabled_synthetic_policy, _loan_application
from test_finance_succession import _claims, _evidence
from test_finance_transfer_dispute_review import _open, _post_transfer
from test_finance_welfare_uses import _admin
from test_signup_http import (
    Setup,
    _fund_synthetic_personal_wallet,
    _prepare_synthetic_goal_payment,
    _seed_contribution_client_member,
    kyc_reviewer,
)
from test_signup_http import setup as setup

from uvse_api.api.journeys import application, finance_requests
from uvse_api.api.journeys.finance_group_penalties import materialize_group_penalty_assessments
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.domains.finance.contribution_programs.models import (
    ContributionCycle,
    ContributionCycleParticipation,
    ContributionParticipation,
    ContributionPaymentAllocation,
    ContributionProgram,
    ContributionRefund,
)
from uvse_api.domains.finance.contributions.models import FinanceGroupPenaltyAssessment
from uvse_api.domains.finance.holds.service import create_hold
from uvse_api.domains.finance.ledger.models import FinanceJournalBatch
from uvse_api.domains.finance.lending.guarantees import (
    decide_loan_guarantee_offer,
    offer_loan_guarantee,
    withdraw_loan_guarantee_consent,
)
from uvse_api.domains.finance.lending.models import FinanceLoan, FinanceLoanApplication
from uvse_api.domains.finance.member_exit.models import (
    MEMBER_EXIT_RESOURCE,
    MemberExitCase,
    MemberExitReview,
)
from uvse_api.domains.finance.requests.models import FinanceDepositIntent
from uvse_api.domains.finance.wallets.models import FinanceWallet, FinanceWalletBalance
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.persons.models import IdentityPersonBinding, VerifiedPerson
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.organizations.models import AdminAssignment, Membership, Organization
from uvse_api.domains.organizations.service import SqlOrganizationAuthority
from uvse_api.infrastructure.outbox.models import OutboxEvent

_CLIENT = "/api/v1/client/finance/exit-requests"


@dataclass(frozen=True)
class ExitActors:
    member: dict[str, str]
    member_id: UUID
    membership_id: UUID
    reviewer: dict[str, str]
    outside: dict[str, str]
    outsider_member: dict[str, str]
    admin_url: str


@pytest.fixture
def actors(setup: Setup, pg_engine: Engine) -> ExitActors:
    member, member_id, membership_id = _seed_contribution_client_member(
        setup, pg_engine, email="voluntary-exit-owner@example.test"
    )
    outsider_member, _, _ = _seed_contribution_client_member(
        setup, pg_engine, email="voluntary-exit-other-member@example.test"
    )
    with Session(pg_engine) as session, session.begin():
        other_branch = Organization(
            kind="branch",
            name="Outside reviewer Branch",
            parent_id=setup.foundation_id,
            parent_kind="foundation",
        )
        session.add(other_branch)
        session.flush()
        other_branch_id = other_branch.id
    reviewer, _ = kyc_reviewer(
        pg_engine, role="branch_admin", organization_id=setup.branch_id, kind="branch"
    )
    outside, _ = kyc_reviewer(
        pg_engine, role="branch_admin", organization_id=other_branch_id, kind="branch"
    )
    return ExitActors(
        member,
        member_id,
        membership_id,
        reviewer,
        outside,
        outsider_member,
        f"/api/v1/admin/finance/branches/{setup.branch_id}/exit-requests",
    )


def _key(headers: dict[str, str]) -> dict[str, str]:
    return {**headers, "Idempotency-Key": token_urlsafe(24)}


def _request_body() -> dict[str, int | bool]:
    return {"expected_membership_version": 1, "confirm_voluntary_exit": True}


def _synthetic_open_deposit(session: Session, member_id: UUID, wallet_id: UUID) -> None:
    deposit_id = uuid4()
    audit = append_audit(
        session,
        action="finance.test.deposit_pending",
        actor_type="system",
        resource_type="finance_deposit_intent",
        resource_id=deposit_id,
        request_id=uuid4(),
        outcome="success",
    )
    session.add(
        FinanceDepositIntent(
            id=deposit_id,
            provider_key="mpesa_daraja_stk",
            member_id=member_id,
            wallet_id=wallet_id,
            amount_minor=15_000,
            payer_ciphertext="unused-synthetic",
            payer_digest="a" * 64,
            callback_token_ciphertext="unused-synthetic",
            callback_token_digest="b" * 64,
            created_audit_id=audit.id,
        )
    )


@pytest.mark.postgres
def test_exit_checklist_keeps_unsettled_co_saver_funds_visible(
    setup: Setup, pg_engine: Engine, goal: Goal
) -> None:
    cosaver, member_id, membership_id = _seed_contribution_client_member(
        setup, pg_engine, email="voluntary-exit-cosaver@example.com"
    )
    _prepare_synthetic_goal_payment(pg_engine, cosaver, member_id)
    with Session(pg_engine) as session, session.begin():
        participation = ContributionParticipation(
            program_id=goal.program_id,
            identity_id=member_id,
            target_type="member",
            state="accepted",
        )
        session.add(participation)
        session.flush()
        participation_id = participation.id
        program_version = session.get_one(ContributionProgram, goal.program_id).version
    assignment = setup.client.post(
        f"/api/v1/admin/grow/contribution-programs/{goal.program_id}/participants/{membership_id}/approve",
        headers=_key(goal.cbo),
        json={"assigned_minor": "1000", "expected_program_version": program_version},
    )
    assert assignment.status_code == 200, assignment.text
    opened = setup.client.post(_CLIENT, headers=_key(cosaver), json=_request_body())
    assert opened.status_code == 201, opened.text
    case_id = opened.json()["case_id"]
    case_url = f"{_CLIENT}/{case_id}"
    before = setup.client.get(case_url, headers=cosaver)
    assert before.status_code == 200, before.text
    assert before.json()["current_blockers"] == []

    with Session(pg_engine) as session, session.begin():
        _fund_synthetic_personal_wallet(session, identity_id=member_id, amount_minor=1_000)
    payment = setup.client.post(
        f"{goal.cycle_path}/payments",
        headers=_key(cosaver),
        json={
            "participation_id": str(participation_id),
            "amount_minor": "1000",
            "wallet_pin": "123456",
        },
    )
    assert payment.status_code == 201, payment.text
    case = setup.client.get(case_url, headers=cosaver)
    assert case.status_code == 200, case.text
    assert case.json()["current_blockers"] == ["personal_goal_settlement"]

    # Simulate retained legacy summaries with no individual refund evidence.
    with Session(pg_engine) as session, session.begin():
        cycle = session.get_one(ContributionCycle, goal.cycle_id)
        collected_minor = cycle.collected_minor
        cycle.collected_minor = 0
        allocation = session.scalars(
            select(ContributionPaymentAllocation).where(
                ContributionPaymentAllocation.participation_id == participation_id,
                ContributionPaymentAllocation.cycle_id == goal.cycle_id,
            )
        ).one()
        allocation_id = allocation.id
    assert setup.client.get(case_url, headers=cosaver).json()["current_blockers"] == [
        "personal_goal_settlement"
    ]
    with Session(pg_engine) as session, session.begin():
        cycle = session.get_one(ContributionCycle, goal.cycle_id)
        cycle.state = "completed"
        cycle.ended_at = session.scalar(select(func.clock_timestamp()))
        session.get_one(ContributionPaymentAllocation, allocation_id).refunded_minor = 1_000
    assert setup.client.get(case_url, headers=cosaver).json()["current_blockers"] == [
        "personal_goal_settlement"
    ]

    with Session(pg_engine) as session, session.begin():
        cycle = session.get_one(ContributionCycle, goal.cycle_id)
        cycle.collected_minor = collected_minor
        cycle.state = "active"
        cycle.ended_at = None
        session.get_one(ContributionPaymentAllocation, allocation_id).refunded_minor = 0
    requested = setup.client.post(
        f"/api/v1/admin/grow/contribution-cycles/{goal.cycle_id}/refunds",
        headers=_key(goal.cbo),
    )
    assert requested.status_code == 200, requested.text
    with Session(pg_engine) as session:
        refund_id = session.scalars(
            select(ContributionRefund.id).where(
                ContributionRefund.payment_allocation_id == allocation_id
            )
        ).one()
    refund_path = f"/api/v1/admin/grow/contribution-refunds/{refund_id}/approve"
    branch = setup.client.post(f"{refund_path}/branch_custodian", headers=_key(goal.branch))
    assert branch.status_code == 200 and branch.json()["state"] == "approved", branch.text
    assert (
        "personal_goal_settlement"
        in setup.client.get(case_url, headers=cosaver).json()["current_blockers"]
    )
    returned = setup.client.post(f"{refund_path}/owner_admin", headers=_key(goal.cbo))
    assert returned.status_code == 200 and returned.json()["state"] == "posted", returned.text
    assert setup.client.get(case_url, headers=cosaver).json()["current_blockers"] == [
        "personal_wallet_balance"
    ]


@pytest.mark.postgres
def test_exit_checklist_covers_both_guarantee_parties_and_unfunded_loan_review(
    setup: Setup, pg_engine: Engine, actors: ExitActors
) -> None:
    guarantor, guarantor_id, guarantor_membership_id = _seed_contribution_client_member(
        setup, pg_engine, email="voluntary-exit-guarantor@example.test"
    )
    parties = [actors.member, guarantor]
    urls: list[str] = []
    for headers in parties:
        _add_recent_totp_proof(pg_engine, headers)
        opened = setup.client.post(_CLIENT, headers=_key(headers), json=_request_body())
        assert opened.status_code == 201, opened.text
        urls.append(f"{_CLIENT}/{opened.json()['case_id']}")

    def assert_checklists(*, borrower_blocked: bool, guarantor_blocked: bool) -> None:
        for headers, url, blocked in zip(
            parties, urls, (borrower_blocked, guarantor_blocked), strict=True
        ):
            response = setup.client.get(url, headers=headers)
            assert response.status_code == 200, response.text
            assert response.json()["current_blockers"] == (
                ["outstanding_repayment_or_guarantee"] if blocked else []
            )

    with Session(pg_engine) as session, session.begin():
        policy, audit_id = _enabled_synthetic_policy(
            session,
            foundation=session.get_one(Organization, setup.foundation_id),
            branch=session.get_one(Organization, setup.branch_id),
            cbo=session.get_one(Organization, setup.cbo_id),
        )
        loan_application = _loan_application(
            policy=policy,
            audit_id=audit_id,
            identity=session.get_one(Identity, actors.member_id),
            membership=session.get_one(Membership, actors.membership_id),
        )
        session.add(loan_application)
        session.flush()
        application_id = loan_application.id
        now = session.execute(select(func.clock_timestamp())).scalar_one()
        authority = SqlOrganizationAuthority(session)
        borrower = authority.membership(actors.membership_id, actors.member_id, now=now)
        assert borrower is not None
        offer = offer_loan_guarantee(
            session,
            authority=authority,
            application_id=application_id,
            borrower=borrower,
            guarantor_id=guarantor_id,
            guarantor_membership_id=guarantor_membership_id,
            maximum_liability_minor=20_000,
            now=now,
            request_id=uuid4(),
        )
        offer_id, disclosure = offer.id, offer.disclosure_digest
    assert_checklists(borrower_blocked=False, guarantor_blocked=False)

    with Session(pg_engine) as session, session.begin():
        now = session.execute(select(func.clock_timestamp())).scalar_one()
        authority = SqlOrganizationAuthority(session)
        target = authority.membership(guarantor_membership_id, guarantor_id, now=now)
        assert target is not None
        decide_loan_guarantee_offer(
            session,
            authority=authority,
            offer_id=offer_id,
            guarantor=target,
            decision="accepted",
            disclosure_digest=disclosure,
            now=now,
            request_id=uuid4(),
        )
    assert_checklists(borrower_blocked=True, guarantor_blocked=True)
    assert setup.client.get(urls[1], headers=actors.member).status_code == 404

    with Session(pg_engine) as session, session.begin():
        withdraw_loan_guarantee_consent(
            session,
            offer_id=offer_id,
            guarantor_identity_id=guarantor_id,
            now=session.execute(select(func.clock_timestamp())).scalar_one(),
            request_id=uuid4(),
        )
    assert_checklists(borrower_blocked=False, guarantor_blocked=False)

    for state in ("review_pending", "approved", "cancelled"):
        with Session(pg_engine) as session, session.begin():
            session.get_one(FinanceLoanApplication, application_id).state = state
        assert_checklists(borrower_blocked=state != "cancelled", guarantor_blocked=False)
    with Session(pg_engine) as session:
        assert session.scalar(select(func.count()).select_from(FinanceLoan)) == 0
        assert session.scalar(select(func.count()).select_from(FinanceJournalBatch)) == 0


@pytest.mark.postgres
def test_exit_checklist_protects_another_members_dispute_and_confidential_succession(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(finance_requests, "get_settings", application.get_settings)
    transfer = _post_transfer(setup, pg_engine, cross_branch=False)
    _add_recent_totp_proof(pg_engine, transfer.recipient)
    request = setup.client.post(_CLIENT, headers=_key(transfer.recipient), json=_request_body())
    assert request.status_code == 201, request.text
    member_url = f"{_CLIENT}/{request.json()['case_id']}"

    dispute = _open(setup, transfer)
    branch, _ = _admin(pg_engine, "branch_admin", setup.branch_id, "branch")
    dispute_receipt = setup.client.get(
        f"/api/v1/client/finance/transfer-disputes/{dispute}/review",
        headers=transfer.recipient,
    )
    claim = setup.client.post(
        _claims(setup.branch_id),
        headers=_key(branch),
        json=_evidence(transfer.membership_id) | {"posted_transfer_id": str(transfer.id)},
    )
    assert claim.status_code == 201, claim.text
    private = setup.client.get(member_url, headers=transfer.recipient)
    assert private.json()["current_blockers"] == ["personal_wallet_balance"]

    offer = setup.client.post(
        f"/api/v1/admin/finance/transfer-disputes/{dispute}/review",
        headers=branch,
        json={
            "decision": "approved",
            "amount_minor": "150",
            "provenance_sha256": dispute_receipt.json()["provenance_sha256"],
        },
    )
    assert offer.status_code == 200, offer.text
    verified = setup.client.post(
        f"{_claims(setup.branch_id)}/{claim.json()['claim_id']}/branch-verification",
        headers=_key(branch),
        json={"outcome": "verified", "terms_sha256": claim.json()["terms_sha256"]},
    )
    assert verified.status_code == 200, verified.text
    updated = setup.client.get(member_url, headers=transfer.recipient)
    assert updated.json()["current_blockers"] == [
        "pending_financial_disputes",
        "personal_wallet_balance",
        "reconciliation_required",
    ]
    assert str(dispute) not in updated.text
    assert claim.json()["claim_id"] not in updated.text
    assert "succession" not in updated.text


@pytest.mark.postgres
def test_exit_review_classifies_current_blockers_without_exposing_assets_or_moving_value(
    setup: Setup,
    pg_engine: Engine,
    actors: ExitActors,
) -> None:
    denied = setup.client.post(_CLIENT, headers=_key(actors.member), json=_request_body())
    assert denied.status_code == 403
    _add_recent_totp_proof(pg_engine, actors.member)
    _add_recent_totp_proof(pg_engine, actors.reviewer)
    request_key = _key(actors.member)

    def file_case() -> tuple[int, dict[str, object]]:
        result = setup.client.post(_CLIENT, headers=request_key, json=_request_body())
        return result.status_code, result.json()

    with ThreadPoolExecutor(max_workers=2) as executor:
        first = executor.submit(file_case)
        replay = executor.submit(file_case)
        opened_code, opened = first.result()
        replay_code, replayed = replay.result()
    assert opened_code == replay_code == 201, (opened, replayed)
    assert opened == replayed
    case_id = UUID(str(opened["case_id"]))
    member_url = f"{_CLIENT}/{case_id}"
    reviewer_url = f"{actors.admin_url}/{case_id}"
    assert setup.client.get(member_url, headers=actors.outsider_member).status_code == 404
    assert setup.client.get(reviewer_url, headers=actors.outside).status_code == 404
    assert setup.client.get(reviewer_url, headers=actors.member).status_code == 401
    assert (
        setup.client.post(_CLIENT, headers=_key(actors.member), json=_request_body()).status_code
        == 409
    )
    expected = setup.client.get(reviewer_url, headers=actors.reviewer)
    assert expected.status_code == 200, expected.text
    assert expected.headers["Cache-Control"] == "no-store"
    assert expected.json()["current_status"] == "no_known_blockers"
    stale = {
        "expected_review_number": expected.json()["next_review_number"],
        "expected_checklist_sha256": expected.json()["checklist_sha256"],
    }

    with Session(pg_engine) as session, session.begin():
        wallet_id = _fund_synthetic_personal_wallet(
            session, identity_id=actors.member_id, amount_minor=12_345
        )
        hold_id = create_hold(
            session,
            wallet_id=wallet_id,
            source_type="test_exit_hold",
            source_id=uuid4(),
            amount_minor=2_345,
        ).id
        _synthetic_open_deposit(session, actors.member_id, wallet_id)
        journals = session.scalar(select(func.count()).select_from(FinanceJournalBatch))

    rejected = setup.client.post(
        f"{reviewer_url}/reviews", headers=_key(actors.reviewer), json=stale
    )
    assert rejected.status_code == 409, rejected.text
    assert rejected.json()["error"]["code"] == "finance_member_exit_checklist_changed"
    observed = setup.client.get(member_url, headers=actors.member)
    assert observed.status_code == 200, observed.text
    assert observed.json()["current_blockers"] == [
        "pending_provider_operations",
        "personal_wallet_balance",
        "wallet_holds",
    ]
    reviewer_observed = setup.client.get(reviewer_url, headers=actors.reviewer)
    assert reviewer_observed.status_code == 200, reviewer_observed.text
    assert "current_blockers" not in reviewer_observed.json()
    assert (
        "12345" not in reviewer_observed.text
        and "pending_provider_operations" not in reviewer_observed.text
    )

    linked, linked_assignment = kyc_reviewer(
        pg_engine,
        role="branch_admin",
        organization_id=setup.branch_id,
        kind="branch",
    )
    assert linked_assignment is not None
    _add_recent_totp_proof(pg_engine, linked)
    with Session(pg_engine) as session, session.begin():
        person = VerifiedPerson(verification_method="manual_photo_id")
        session.add(person)
        session.flush()
        linked_id = session.get_one(AdminAssignment, linked_assignment).user_id
        session.add_all(
            [
                IdentityPersonBinding(identity_id=actors.member_id, person_id=person.id),
                IdentityPersonBinding(identity_id=linked_id, person_id=person.id),
            ]
        )
    same_person = setup.client.post(
        f"{reviewer_url}/reviews",
        headers=_key(linked),
        json=stale
        | {
            "expected_checklist_sha256": reviewer_observed.json()["checklist_sha256"],
        },
    )
    assert same_person.status_code == 403, same_person.text
    assert (
        same_person.json()["error"]["code"] == "finance_member_exit_independent_reviewer_required"
    )

    review_key = _key(actors.reviewer)
    refreshed = stale | {"expected_checklist_sha256": reviewer_observed.json()["checklist_sha256"]}
    reviewed = setup.client.post(f"{reviewer_url}/reviews", headers=review_key, json=refreshed)
    again = setup.client.post(f"{reviewer_url}/reviews", headers=review_key, json=refreshed)
    assert reviewed.status_code == again.status_code == 200, (reviewed.text, again.text)
    assert reviewed.json() == again.json()
    assert reviewed.json()["outcome"] == "resolution_required"
    assert (
        setup.client.get(member_url, headers=actors.member).json()["latest_review_blockers"]
        == observed.json()["current_blockers"]
    )

    with Session(pg_engine) as session:
        assert session.get_one(FinanceWalletBalance, wallet_id).held_minor == 2_345
        assert session.get_one(FinanceWalletBalance, wallet_id).posted_minor == 12_345
        assert session.scalar(select(func.count()).select_from(FinanceJournalBatch)) == journals
        row = session.get_one(MemberExitReview, (case_id, 1))
        audit = session.get_one(AuditRecord, row.audit_id)
        assert audit.scope_id is None
        assert audit.details == {
            "state": "resolution_required",
            "terms_sha256": f"sha256:{row.checklist_sha256}",
        }
        assert (
            session.scalar(
                select(func.count())
                .select_from(OutboxEvent)
                .where(OutboxEvent.resource_type == MEMBER_EXIT_RESOURCE)
            )
            == 2
        )
        assert hold_id is not None


@pytest.mark.postgres
@pytest.mark.parametrize(
    ("opened_round", "archived_group"),
    [(True, False), (False, False), (True, True), (False, True)],
    ids=["completed", "never-opened", "archived-completed", "archived-never-opened"],
)
def test_exit_checklist_keeps_overdue_mgr_penalty_visible_during_assessment(
    setup: Setup, pg_engine: Engine, actors: ExitActors, opened_round: bool, archived_group: bool
) -> None:
    _add_recent_totp_proof(pg_engine, actors.member)
    _add_recent_totp_proof(pg_engine, actors.reviewer)
    opened = setup.client.post(_CLIENT, headers=_key(actors.member), json=_request_body())
    assert opened.status_code == 201, opened.text
    case_id = opened.json()["case_id"]
    member_url = f"{_CLIENT}/{case_id}"
    reviewer_url = f"{actors.admin_url}/{case_id}"
    clear = setup.client.get(reviewer_url, headers=actors.reviewer)
    assert clear.status_code == 200 and clear.json()["current_status"] == "no_known_blockers"
    initial_review = {
        "expected_review_number": clear.json()["next_review_number"],
        "expected_checklist_sha256": clear.json()["checklist_sha256"],
    }
    with Session(pg_engine) as session, session.begin():
        now = session.scalar(select(func.clock_timestamp()))
        assert now is not None
        group_id = setup.group_id
        if archived_group:
            departed_cbo = Organization(
                kind="cbo", name="Former CBO", parent_id=setup.branch_id, parent_kind="branch"
            )
            session.add(departed_cbo)
            session.flush()
            departed_group = Organization(
                kind="group", name="Former Group", parent_id=departed_cbo.id, parent_kind="cbo"
            )
            session.add(departed_group)
            session.flush()
            group_id = departed_group.id
            session.add(
                Membership(
                    user_id=actors.member_id,
                    cbo_id=departed_cbo.id,
                    group_id=group_id,
                    group_parent_id=departed_cbo.id,
                    state="revoked",
                    starts_at=now - timedelta(days=10),
                    revoked_at=now - timedelta(hours=1),
                )
            )
        program = ContributionProgram(
            owner_type="organization",
            owner_organization_id=group_id,
            scope_organization_id=group_id,
            initiator_identity_id=actors.member_id,
            program_type="merry_go_round",
            funding_mode="rotation",
            title="Synthetic completed rotation",
            beneficiary_type="organization",
            beneficiary_organization_id=group_id,
            state="completed",
        )
        session.add(program)
        session.flush()
        cycle = ContributionCycle(
            program_id=program.id,
            cycle_number=1,
            program_version=program.version,
            target_minor=50_000,
            state="completed" if opened_round else "expired",
            starts_at=now - timedelta(days=8),
            due_at=now - timedelta(days=1),
            ended_at=now,
        )
        member = ContributionParticipation(
            program_id=program.id,
            target_type="member",
            identity_id=actors.member_id,
            state="approved",
            assigned_minor=50_000,
        )
        session.add_all([cycle, member])
        session.flush()
        enrollment = ContributionCycleParticipation(
            cycle_id=cycle.id,
            participation_id=member.id,
            assigned_minor=50_000,
            state="enrolled",
        )
        session.add(enrollment)
        session.flush()
        enrollment_id = enrollment.id
        journals = session.scalar(select(func.count()).select_from(FinanceJournalBatch))
        if archived_group:
            session.get_one(Organization, group_id).state = "inactive"

    expected = ["unresolved_penalties"] if opened_round else []
    before = setup.client.get(member_url, headers=actors.member)
    assert before.status_code == 200 and before.json()["current_blockers"] == expected

    reviewed = setup.client.post(
        f"{reviewer_url}/reviews", headers=_key(actors.reviewer), json=initial_review
    )
    if opened_round:
        assert reviewed.status_code == 409, reviewed.text
        assert reviewed.json()["error"]["code"] == "finance_member_exit_checklist_changed"
        blocked = setup.client.get(reviewer_url, headers=actors.reviewer)
        assert blocked.status_code == 200 and "unresolved_penalties" not in blocked.text
        reviewed = setup.client.post(
            f"{reviewer_url}/reviews",
            headers=_key(actors.reviewer),
            json=initial_review | {"expected_checklist_sha256": blocked.json()["checklist_sha256"]},
        )
    assert reviewed.status_code == 200, reviewed.text
    assert reviewed.json()["outcome"] == (
        "resolution_required" if opened_round else "reviewed_clear"
    )

    if archived_group:
        with Session(pg_engine) as worker, worker.begin():
            assert materialize_group_penalty_assessments(worker, now=now, limit=10) == 0
            assert worker.get(FinanceGroupPenaltyAssessment, enrollment_id) is None
        with Session(pg_engine) as session, session.begin():
            session.get_one(Organization, group_id).state = "active"

    with Session(pg_engine) as worker, worker.begin():
        assert materialize_group_penalty_assessments(worker, now=now, limit=10) == int(opened_round)
        # The other connection cannot see the worker's uncommitted assessment.
        during = setup.client.get(member_url, headers=actors.member)
        assert during.status_code == 200 and during.json()["current_blockers"] == expected
        with Session(pg_engine) as observer:
            assert observer.get(FinanceGroupPenaltyAssessment, enrollment_id) is None

    after = setup.client.get(member_url, headers=actors.member)
    assert after.status_code == 200 and after.json()["current_blockers"] == expected
    with Session(pg_engine) as session:
        assert bool(session.get(FinanceGroupPenaltyAssessment, enrollment_id)) is opened_round
        assert session.get_one(Identity, actors.member_id).status == "active"
        assert session.get_one(Membership, actors.membership_id).state == "active"
        assert session.scalar(select(func.count()).select_from(FinanceJournalBatch)) == journals


@pytest.mark.postgres
def test_clear_review_is_immutable_point_in_time_evidence_and_member_can_withdraw(
    setup: Setup,
    pg_engine: Engine,
    actors: ExitActors,
) -> None:
    _add_recent_totp_proof(pg_engine, actors.member)
    _add_recent_totp_proof(pg_engine, actors.reviewer)
    opened = setup.client.post(_CLIENT, headers=_key(actors.member), json=_request_body())
    assert opened.status_code == 201, opened.text
    case_id = UUID(opened.json()["case_id"])
    reviewer_url = f"{actors.admin_url}/{case_id}"
    snapshot = setup.client.get(reviewer_url, headers=actors.reviewer)
    assert snapshot.status_code == 200, snapshot.text
    review = setup.client.post(
        f"{reviewer_url}/reviews",
        headers=_key(actors.reviewer),
        json={
            "expected_review_number": 1,
            "expected_checklist_sha256": snapshot.json()["checklist_sha256"],
        },
    )
    assert review.status_code == 200, review.text
    assert review.json()["outcome"] == "reviewed_clear"
    with Session(pg_engine) as session:
        assert session.get_one(Identity, actors.member_id).status == "active"
        assert session.get_one(Membership, actors.membership_id).state == "active"
        assert (
            session.scalar(
                select(FinanceWallet.id).where(FinanceWallet.identity_id == actors.member_id)
            )
            is None
        )
    with pytest.raises(IntegrityError, match="Voluntary exit evidence is immutable"):
        with Session(pg_engine) as session, session.begin():
            session.execute(
                text("DELETE FROM uvse_finance_member_exit_review WHERE case_id = :case"),
                {"case": case_id},
            )

    member_url = f"{_CLIENT}/{case_id}"
    withdrawn = setup.client.post(
        f"{member_url}/withdraw", headers=_key(actors.member), json={"expected_review_number": 2}
    )
    assert withdrawn.status_code == 200, withdrawn.text
    assert withdrawn.json()["outcome"] == "withdrawn"
    assert (
        setup.client.get(member_url, headers=actors.member).json()["current_status"] == "withdrawn"
    )
    reopened = setup.client.post(_CLIENT, headers=_key(actors.member), json=_request_body())
    assert reopened.status_code == 201, reopened.text
    assert reopened.json()["case_id"] != str(case_id)

    with Session(pg_engine) as session, session.begin():
        case = session.get_one(MemberExitCase, UUID(reopened.json()["case_id"]))
        assert case.membership_id == actors.membership_id
        new_foundation = Organization(kind="foundation", name="Replacement Foundation")
        session.add(new_foundation)
        session.flush()
        session.get_one(Organization, setup.branch_id).parent_id = new_foundation.id
    moved_case = f"{actors.admin_url}/{reopened.json()['case_id']}"
    assert setup.client.get(moved_case, headers=actors.reviewer).status_code == 404
    assert (
        setup.client.get(f"{_CLIENT}/{reopened.json()['case_id']}", headers=actors.member).json()[
            "current_status"
        ]
        == "scope_changed"
    )

    with Session(pg_engine) as session, session.begin():
        bearer = actors.reviewer["Authorization"].partition(" ")[2]
        reviewer_session = session.scalars(
            select(IdentitySession).where(
                IdentitySession.token_digest == sha256(bearer.encode()).hexdigest()
            )
        ).one()
        reviewer_session.revoked_at = session.execute(select(func.clock_timestamp())).scalar_one()
    assert (
        setup.client.get(
            f"{actors.admin_url}/{reopened.json()['case_id']}", headers=actors.reviewer
        ).status_code
        == 401
    )
    assert (
        setup.client.get("/api/v1/client/finance/exit-inventory", headers=actors.member).status_code
        == 200
    )
