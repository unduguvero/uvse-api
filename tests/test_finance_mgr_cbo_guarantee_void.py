"""Governed pre-payout cancellation returns only the original unpaid CBO principal."""

from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from typing import Literal
from uuid import UUID

import pytest
from conftest import downgrade_migration_step
from sqlalchemy import Engine, func, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session
from test_finance_group_penalty_waivers import GroupFixture, _key
from test_finance_group_penalty_waivers import group_waiver as group_waiver
from test_finance_mgr_cbo_guarantee_terms import (
    _agreement_sha,
    _route,
    _run_wallet_recovery,
    _seed_cbo,
    _terms_body,
)
from test_finance_mgr_cbo_guarantee_use import _approver
from test_finance_mgr_recovery import RecoveryFixture
from test_finance_mgr_recovery import recovery_case as recovery_case
from test_merry_go_round_reversal import _key as _review_key
from test_mgr_savings_reversal import _open_reversal
from test_signup_http import Setup, _fund_synthetic_personal_wallet, kyc_reviewer
from test_signup_http import setup as setup

from uvse_api.api.journeys import application, finance_requests
from uvse_api.domains.finance.contribution_programs.models import (
    ContributionCycle,
    ContributionPaymentAllocation,
    ContributionRefund,
)
from uvse_api.domains.finance.contribution_programs.service import reconcile_contribution_cycle
from uvse_api.domains.finance.ledger.models import FinanceJournalBatch, FinanceJournalEntry
from uvse_api.domains.finance.merry_go_round import service
from uvse_api.domains.finance.merry_go_round.cbo_guarantee_sources import (
    CBO_GUARANTEE_REFUND_SOURCE,
)
from uvse_api.domains.finance.merry_go_round.cbo_guarantee_use_models import (
    MerryGoRoundCboGuaranteeUse,
)
from uvse_api.domains.finance.merry_go_round.cbo_guarantee_void_models import (
    MerryGoRoundCboGuaranteeVoid,
)
from uvse_api.domains.finance.merry_go_round.reversal_models import MerryGoRoundAllocationReversal
from uvse_api.domains.finance.wallets.models import FinanceWalletBalance
from uvse_api.domains.organizations.service import SqlOrganizationAuthority

pytestmark = pytest.mark.postgres


@pytest.mark.parametrize(
    "scenario",
    ["unpaid_before_split", "unpaid_after_split", "partly_repaid", "fully_repaid", "concurrent"],
)
def test_mgr_guarantee_cancellation_restores_or_holds_all_sources(
    setup: Setup,
    pg_engine: Engine,
    recovery_case: RecoveryFixture,
    group_waiver: GroupFixture,
    monkeypatch: pytest.MonkeyPatch,
    scenario: Literal[
        "unpaid_before_split", "unpaid_after_split", "partly_repaid", "fully_repaid", "concurrent"
    ],
) -> None:
    monkeypatch.setattr(finance_requests, "get_settings", application.get_settings)
    case = recovery_case
    treasury, officers = _seed_cbo(setup, pg_engine, group_waiver)
    _run_wallet_recovery(setup, pg_engine, case)
    expected_split = scenario != "unpaid_before_split"
    principal = 37_655 if expected_split else 20_000
    proposal = setup.client.post(_route(case), headers=case.actor[0], json=_terms_body(principal))
    assert proposal.status_code == 200, proposal.text
    commitment = UUID(proposal.json()["commitment_id"])
    terms = {"terms_sha256": proposal.json()["terms_sha256"]}
    client = f"/api/v1/client/grow/merry-go-round/cbo-guarantees/{commitment}"
    for office, officer in zip(("chairperson", "secretary", "treasurer"), officers, strict=True):
        vote = setup.client.post(
            f"{client}/vote",
            headers=officer[0],
            json={"office": office, "decision": "approved", **terms},
        )
        assert vote.status_code == 200, vote.text
    agreement_sha = _agreement_sha(setup, case.actor, client)
    assent = setup.client.post(
        f"{client}/assent",
        headers=case.actor[0],
        json={
            "decision": "accepted",
            "wallet_pin": "123456",
            "agreement_sha256": agreement_sha,
            **terms,
        },
    )
    assert assent.status_code == 200, assent.text
    admin, _ = _approver(pg_engine, setup)
    use = setup.client.post(
        f"{client.replace('/client/', '/admin/')}/use", headers=admin, json=terms
    )
    assert use.status_code == 200, use.text
    if scenario == "unpaid_before_split":
        with pg_engine.begin() as conn:
            downgrade = conn.begin_nested()
            downgrade_migration_step(conn, "0147_mgr_cbo_guarantee_void")
            assert (
                conn.scalar(
                    text("SELECT to_regprocedure('uvse_mgr_cbo_guarantee_void_proven(uuid)')")
                )
                is None
            )
            assert (
                conn.scalar(
                    text("""
                SELECT principal_minor FROM uvse_finance_mgr_cbo_guarantee_use
                WHERE commitment_id = :commitment
            """),
                    {"commitment": commitment},
                )
                == principal
            )
            downgrade.rollback()

    repay_body = {
        "amount_minor": str(principal // 2),
        "wallet_pin": "123456",
        "confirm_repayment": True,
        **terms,
    }
    if scenario in {"partly_repaid", "fully_repaid", "concurrent"}:
        with Session(pg_engine) as session, session.begin():
            _fund_synthetic_personal_wallet(session, identity_id=case.actor[1], amount_minor=30_000)
    if scenario in {"partly_repaid", "fully_repaid"}:
        payment = setup.client.post(
            f"{client}/repayments/1", headers=_key(case.actor), json=repay_body
        )
        assert payment.status_code == 201, payment.text
    if scenario == "fully_repaid":
        payment = setup.client.post(
            f"{client}/repayments/2",
            headers=_key(case.actor),
            json=repay_body | {"amount_minor": str(principal - principal // 2)},
        )
        assert payment.status_code == 201, payment.text

    plan = setup.client.get(f"{client}/repayments", headers=case.actor[0])
    assert plan.status_code == 200, plan.text
    assert plan.json()["state"] == ("repaid" if scenario == "fully_repaid" else "repayable")
    with Session(pg_engine) as session:
        treasury_before = session.get_one(FinanceWalletBalance, treasury).posted_minor
        wallet_before = session.get_one(FinanceWalletBalance, case.wallet_id).posted_minor
        journal_before = session.scalar(select(func.count()).select_from(FinanceJournalBatch))

    opener, _ = kyc_reviewer(
        pg_engine, role="group_leader", organization_id=setup.group_id, kind="group"
    )
    group, _ = kyc_reviewer(
        pg_engine, role="group_leader", organization_id=setup.group_id, kind="group"
    )
    branch, _ = kyc_reviewer(
        pg_engine, role="branch_admin", organization_id=setup.branch_id, kind="branch"
    )
    url, snapshot = _open_reversal(setup, case.cycle_id, opener)
    first = setup.client.post(f"{url}/approve/group", headers=_review_key(group), json=snapshot)
    assert first.status_code == 200 and first.json()["approved_sides"] == ["group"], first.text
    with Session(pg_engine) as session, session.begin():
        session.get_one(MerryGoRoundCboGuaranteeUse, commitment, with_for_update=True)
        busy = setup.client.post(
            f"{url}/approve/branch", headers=_review_key(branch), json=snapshot
        )
        assert busy.status_code == 200 and busy.json()["state"] == "pending", busy.text
        assert busy.json()["blocker"] == "financial_accounts_busy"

    if scenario == "concurrent":
        starts = Barrier(2, timeout=15)

        def cancel() -> tuple[int, dict[str, object]]:
            starts.wait()
            response = setup.client.post(
                f"{url}/approve/branch", headers=_review_key(branch), json=snapshot
            )
            return response.status_code, response.json()

        def repay() -> int:
            starts.wait()
            return setup.client.post(
                f"{client}/repayments/1", headers=_key(case.actor), json=repay_body
            ).status_code

        with ThreadPoolExecutor(max_workers=2) as executor:
            cancellation = executor.submit(cancel)
            repayment = executor.submit(repay)
            status, decision = cancellation.result(timeout=45)
            repayment_status = repayment.result(timeout=45)
        assert status == 200 and repayment_status in {201, 409}, (decision, repayment_status)
        assert not (repayment_status == 201 and decision["state"] == "posted")
        done = setup.client.post(
            f"{url}/approve/branch", headers=_review_key(branch), json=snapshot
        )
        assert done.status_code == 200, done.text
        with Session(pg_engine) as session:
            paid = session.scalar(select(func.uvse_mgr_cbo_guarantee_has_repayment(commitment)))
            voided = session.get(MerryGoRoundCboGuaranteeVoid, commitment) is not None
            assert (paid, voided) == (repayment_status == 201, repayment_status == 409)
            assert session.get_one(
                FinanceWalletBalance, treasury
            ).posted_minor == treasury_before + (principal if voided else principal // 2)
        assert done.json()["state"] == ("posted" if voided else "pending")
        return

    final_key = _review_key(branch)
    final = setup.client.post(f"{url}/approve/branch", headers=final_key, json=snapshot)
    assert final.status_code == 200, final.text
    result = final.json()
    assert result["approved_sides"] == ["branch", "group"]
    if scenario in {"partly_repaid", "fully_repaid"}:
        assert (result["state"], result["blocker"]) == (
            "pending",
            "mgr_cbo_guarantee_repayment_recorded",
        )
        with Session(pg_engine) as session:
            assert session.get(MerryGoRoundCboGuaranteeVoid, commitment) is None
            assert session.scalar(select(func.count()).select_from(ContributionRefund)) == 0
            assert (
                session.scalar(select(func.count()).select_from(FinanceJournalBatch))
                == journal_before
            )
            assert session.get_one(FinanceWalletBalance, treasury).posted_minor == treasury_before
            assert (
                session.get_one(FinanceWalletBalance, case.wallet_id).posted_minor == wallet_before
            )
            assert session.get_one(ContributionCycle, case.cycle_id).state == "active"
        return

    assert (result["state"], result["blocker"]) == ("posted", None)
    replay = setup.client.post(f"{url}/approve/branch", headers=final_key, json=snapshot)
    assert replay.status_code == 200 and replay.json() == result, replay.text
    voided = setup.client.get(f"{client}/repayments", headers=case.actor[0])
    assert voided.status_code == 200 and voided.json()["state"] == "voided", voided.text
    assert voided.json()["installments"] == plan.json()["installments"]
    assert voided.json()["next_ordinal"] is None
    assert (
        setup.client.post(
            f"{client}/repayments/1", headers=_key(case.actor), json=repay_body
        ).status_code
        == 409
    )

    with Session(pg_engine) as session, session.begin():
        original = session.get_one(MerryGoRoundCboGuaranteeUse, commitment)
        cancelled = session.get_one(MerryGoRoundCboGuaranteeVoid, commitment)
        refund = session.get_one(ContributionRefund, cancelled.refund_id)
        assert original.allocation_id is not None and refund.journal_batch_id is not None
        allocation = session.get_one(ContributionPaymentAllocation, original.allocation_id)
        assert cancelled.reversal_case_id == UUID(result["case_id"])
        assert (
            refund.destination_wallet_id == treasury
            and refund.destination_savings_account_id is None
        )
        assert refund.amount_minor == allocation.refunded_minor == principal
        journal = session.get_one(FinanceJournalBatch, refund.journal_batch_id)
        assert journal.source_type == CBO_GUARANTEE_REFUND_SOURCE and journal.source_id == refund.id
        assert set(
            session.execute(
                select(
                    FinanceJournalEntry.account_id,
                    FinanceJournalEntry.direction,
                    FinanceJournalEntry.amount_minor,
                ).where(FinanceJournalEntry.journal_batch_id == journal.id)
            )
        ) == {
            (original.escrow_ledger_id, "debit", principal),
            (original.source_ledger_id, "credit", principal),
        }
        assert (
            session.get_one(FinanceWalletBalance, treasury).posted_minor
            == treasury_before + principal
            == 50_000
        )
        assert (
            session.get_one(FinanceWalletBalance, case.wallet_id).posted_minor
            == wallet_before + 12_345
        )
        assert session.scalar(
            select(func.count()).select_from(MerryGoRoundAllocationReversal)
        ) == int(expected_split)
        assert session.scalar(select(func.uvse_mgr_cbo_guarantee_void_proven(refund.id))) is True
        assert (
            reconcile_contribution_cycle(
                session, cycle_id=case.cycle_id, authority=SqlOrganizationAuthority(session)
            )
            == 0
        )
        # Isolate the historical settlement predicate from the incomplete future rotation in this fixture.
        monkeypatch.setattr(service, "latest_rotation_is_complete", lambda *_args, **_kwargs: True)
        assert service.rotation_is_settled_for_exit(session, program_id=case.program_id)
        for statement in (
            "TRUNCATE uvse_finance_mgr_cbo_guarantee_void",
            "UPDATE uvse_finance_contribution_refund SET amount_minor = amount_minor WHERE id = :refund",
        ):
            with pytest.raises(DBAPIError, match="immutable"), session.begin_nested():
                session.execute(text(statement), {"refund": refund.id})
