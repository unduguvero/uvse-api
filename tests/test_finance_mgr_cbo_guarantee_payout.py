"""A booked CBO guarantee does not stand in for an MGR recipient's own payment."""

from dataclasses import replace
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import pytest
from sqlalchemy import Engine, func, select
from sqlalchemy.orm import Session
from test_finance_group_penalty_policy import _turn
from test_finance_group_penalty_waivers import GroupFixture
from test_finance_group_penalty_waivers import group_waiver as group_waiver
from test_finance_mgr_cbo_guarantee_terms import _agreement_sha, _route, _seed_cbo, _terms_body
from test_finance_mgr_cbo_guarantee_use import _approver
from test_finance_mgr_recovery import RecoveryFixture
from test_finance_mgr_recovery import recovery_case as recovery_case
from test_finance_mgr_recovery_attempt import (
    _attempt,
    _dispatch,
    _grant,
    _synthetic_committed_grace,
)
from test_signup_http import Setup, _fund_synthetic_personal_wallet
from test_signup_http import setup as setup

from uvse_api.api.journeys import application, finance_requests
from uvse_api.api.journeys.finance_group_penalties import run_group_penalty_assessments
from uvse_api.api.journeys.finance_merry_go_round_payout_worker import (
    dispatch_merry_go_round_payout_jobs,
)
from uvse_api.api.journeys.finance_mgr_recovery_notice_worker import run_mgr_recovery_notices
from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.domains.finance.contribution_programs.models import (
    ContributionCycle,
    ContributionCycleParticipation,
    ContributionParticipation,
    ContributionPaymentCommand,
    ContributionPayout,
)
from uvse_api.domains.finance.contribution_programs.service import (
    ensure_branch_escrow,
    post_contribution_payment,
)
from uvse_api.domains.finance.holds.service import create_hold
from uvse_api.domains.finance.ledger.models import FinanceJournalBatch, FinanceJournalEntry
from uvse_api.domains.finance.merry_go_round.cbo_guarantee_use_models import (
    MerryGoRoundCboGuaranteeUse,
)
from uvse_api.domains.finance.merry_go_round.models import MerryGoRoundRecipient, MerryGoRoundRound
from uvse_api.domains.finance.wallets.models import FinanceWallet, FinanceWalletBalance
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.organizations.service import SqlOrganizationAuthority
from uvse_api.infrastructure.jobs.models import DurableJob

_ASSIGNED = 50_000
_POT = 25_000


def _book_guarantee(
    setup: Setup, engine: Engine, group: GroupFixture, case: RecoveryFixture
) -> UUID:
    _, officers = _seed_cbo(setup, engine, group)
    proposal = setup.client.post(_route(case), headers=case.actor[0], json=_terms_body(_ASSIGNED))
    assert proposal.status_code == 200, proposal.text
    commitment_id = UUID(proposal.json()["commitment_id"])
    terms = {"terms_sha256": proposal.json()["terms_sha256"]}
    path = f"/api/v1/client/grow/merry-go-round/cbo-guarantees/{commitment_id}"
    for office, officer in zip(("chairperson", "secretary", "treasurer"), officers, strict=True):
        vote = setup.client.post(
            f"{path}/vote",
            headers=officer[0],
            json={"office": office, "decision": "approved", **terms},
        )
        assert vote.status_code == 200, vote.text
    agreement_sha = _agreement_sha(setup, case.actor, path)
    assent = setup.client.post(
        f"{path}/assent",
        headers=case.actor[0],
        json={
            "decision": "accepted",
            "wallet_pin": "123456",
            "agreement_sha256": agreement_sha,
            **terms,
        },
    )
    assert assent.status_code == 200 and assent.json()["state"] == "ready_for_admin", assent.text
    admin, _ = _approver(engine, setup)
    use = setup.client.post(f"{path.replace('/client/', '/admin/')}/use", headers=admin, json=terms)
    assert use.status_code == 200 and use.json()["principal_minor"] == str(_ASSIGNED), use.text
    return commitment_id


@pytest.mark.postgres
@pytest.mark.parametrize("borrower_is_recipient", [True, False], ids=["borrower", "other-member"])
def test_payout_worker_counts_only_the_scheduled_recipients_own_payment(
    pg_engine: Engine,
    setup: Setup,
    group_waiver: GroupFixture,
    recovery_case: RecoveryFixture,
    monkeypatch: pytest.MonkeyPatch,
    borrower_is_recipient: bool,
) -> None:
    monkeypatch.setattr(finance_requests, "get_settings", application.get_settings)
    case, group = recovery_case, group_waiver
    ordinary_member_id = group.observer[1]
    recipient_id = case.actor[1] if borrower_is_recipient else ordinary_member_id

    with Session(pg_engine) as session, session.begin():
        authority = SqlOrganizationAuthority(session)
        cycle_id = (
            _turn(session, group, case.program_id, rotation=1, position=2).cycle_id
            if borrower_is_recipient
            else case.cycle_id
        )
        cycle = session.get_one(ContributionCycle, cycle_id)
        cycle.escrow_account_id = ensure_branch_escrow(
            session, authority=authority, branch_organization_id=setup.branch_id
        ).id
        assignments = {
            participant.identity_id: (assignment.id, participant.id)
            for assignment, participant in session.execute(
                select(ContributionCycleParticipation, ContributionParticipation)
                .join(ContributionParticipation)
                .where(ContributionCycleParticipation.cycle_id == cycle_id)
            )
        }
        case = replace(case, cycle_id=cycle_id, obligation_id=assignments[case.actor[1]][0])
        recipient = session.scalars(
            select(MerryGoRoundRecipient)
            .join(MerryGoRoundRound, MerryGoRoundRound.recipient_id == MerryGoRoundRecipient.id)
            .where(MerryGoRoundRound.cycle_id == cycle_id)
        ).one()
        assert recipient.identity_id == recipient_id
        # The real completion worker validates email syntax when writing its local outbox.
        session.get_one(Identity, ordinary_member_id).email = "mgr-payout-member@example.com"
        session.get_one(Identity, case.actor[1]).email = "mgr-payout-borrower@example.com"
        ordinary_wallet_id = _fund_synthetic_personal_wallet(
            session, identity_id=ordinary_member_id, amount_minor=_ASSIGNED
        )
        overdue_at = cycle.due_at
        # Book the ordinary contribution before advancing the synthetic cycle past its deadline.
        cycle.due_at = datetime.now(UTC) + timedelta(minutes=10)
        session.flush()
        ordinary_payment = post_contribution_payment(
            session,
            payer_identity_id=ordinary_member_id,
            source_wallet_id=ordinary_wallet_id,
            participation_id=assignments[ordinary_member_id][1],
            cycle_id=cycle_id,
            amount_minor=_ASSIGNED,
            idempotency_key=uuid4(),
            request_id=uuid4(),
            authority=authority,
        )
        ordinary_command_id = ordinary_payment.payment_command_id
        cycle.due_at = overdue_at
        borrower_balance = session.get_one(FinanceWalletBalance, case.wallet_id).posted_minor
        create_hold(
            session,
            wallet_id=case.wallet_id,
            amount_minor=borrower_balance,
            source_type="test.mgr.cbo_guarantee_payout",
            source_id=case.obligation_id,
        )

    if borrower_is_recipient:
        assert run_group_penalty_assessments(pg_engine, limit=10) >= 1
    run_mgr_recovery_notices(pg_engine, environment="test")
    _synthetic_committed_grace(pg_engine, case.obligation_id)
    _grant(setup, member=case.actor, obligation_id=case.obligation_id, maximum_minor=_ASSIGNED)
    assert _dispatch(pg_engine) == 1
    with Session(pg_engine) as session:
        attempted = _attempt(session, case.obligation_id)
        assert attempted.reason == "no_available_funds" and attempted.allocation_id is None
        assert (
            attempted.cycle_id,
            attempted.member_id,
            attempted.applied_minor,
            attempted.remaining_minor,
        ) == (cycle_id, case.actor[1], 0, _ASSIGNED)

    commitment_id = _book_guarantee(setup, pg_engine, group, case)
    recipient_wallet_id = case.wallet_id if borrower_is_recipient else ordinary_wallet_id
    with Session(pg_engine) as session:
        use = session.get_one(MerryGoRoundCboGuaranteeUse, commitment_id)
        assert use.state == "posted" and use.obligation_id == case.obligation_id
        assert (
            session.scalar(select(func.uvse_mgr_cbo_guarantee_payment_proven(use.allocation_id)))
            is True
        )
        assert use.payment_command_id is not None and ordinary_command_id is not None
        guarantee = session.get_one(ContributionPaymentCommand, use.payment_command_id)
        assert guarantee.payer_identity_id == case.actor[1]
        assert guarantee.funding_basis == "overdue_cbo_guarantee"
        ordinary = session.get_one(ContributionPaymentCommand, ordinary_command_id)
        assert ordinary.payer_identity_id == ordinary_member_id
        assert ordinary.funding_basis == "owner_wallet"
        assert session.get_one(ContributionCycle, cycle_id).collected_minor == 2 * _ASSIGNED
        before = session.get_one(FinanceWalletBalance, recipient_wallet_id).posted_minor

    assert dispatch_merry_go_round_payout_jobs(pg_engine, setup.crypto) == 1
    assert dispatch_merry_go_round_payout_jobs(pg_engine, setup.crypto) == 0
    with Session(pg_engine) as session:
        job = session.scalars(
            select(DurableJob).where(
                DurableJob.job_type == "finance.merry_go_round.payout",
                DurableJob.subject_id == cycle_id,
            )
        ).one()
        assert job.status == "completed", (job.status, job.last_error_code)
        payout = session.scalars(
            select(ContributionPayout).where(ContributionPayout.cycle_id == cycle_id)
        ).one()
        assert payout.beneficiary_identity_id == recipient_id and payout.amount_minor == _POT
        balance = session.get_one(FinanceWalletBalance, recipient_wallet_id)
        journal = session.scalar(
            select(FinanceJournalBatch).where(
                FinanceJournalBatch.source_type == "finance.contribution.payout",
                FinanceJournalBatch.source_id == payout.id,
            )
        )
        assert (
            session.get_one(FinanceWalletBalance, case.wallet_id).posted_minor == borrower_balance
        )
        if borrower_is_recipient:
            assert payout.state == "held_for_review" and balance.posted_minor == before
            assert payout.destination_wallet_id is None and payout.journal_batch_id is None
            assert journal is None and payout.posted_at is None
            assert session.get_one(ContributionCycle, cycle_id).state == "release_pending"
            assert payout.recovery_hold_audit_id is not None
            audit = session.get_one(AuditRecord, payout.recovery_hold_audit_id)
            assert audit.resource_id == cycle_id
            assert audit.details["reason_code"] == "recipient_recovery_funding"
        else:
            assert payout.state == "posted" and balance.posted_minor == before + _POT
            assert payout.destination_wallet_id == recipient_wallet_id
            assert journal is not None and payout.journal_batch_id == journal.id
            assert session.get_one(ContributionCycle, cycle_id).state == "completed"
            assert payout.recovery_hold_audit_id is None
            ledger_id = session.get_one(FinanceWallet, recipient_wallet_id).ledger_account_id
            credit = session.scalars(
                select(FinanceJournalEntry).where(
                    FinanceJournalEntry.journal_batch_id == journal.id,
                    FinanceJournalEntry.account_id == ledger_id,
                    FinanceJournalEntry.direction == "credit",
                )
            ).one()
            assert credit.amount_minor == _POT
