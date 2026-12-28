"""Governed restoration of mixed MGR wallet and ordinary personal savings funding."""

from typing import Literal
from uuid import UUID

import pytest
from sqlalchemy import Engine, func, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session
from test_finance_group_penalty_waivers import _key
from test_finance_group_penalty_waivers import group_waiver as group_waiver
from test_finance_mgr_recovery import RecoveryFixture
from test_finance_mgr_recovery import recovery_case as recovery_case
from test_finance_mgr_savings_recovery import _finish_wallet_attempt, _path, _terms
from test_merry_go_round_reversal import _key as _review_key
from test_signup_http import Setup, _fund_synthetic_personal_wallet, kyc_reviewer
from test_signup_http import setup as setup

from uvse_api.api.journeys import application
from uvse_api.api.journeys.finance_mgr_recovery_notice_worker import run_mgr_recovery_notices
from uvse_api.domains.finance.contribution_programs.models import (
    ContributionCycle,
    ContributionPaymentAllocation,
    ContributionRefund,
    MerryGoRoundObligationAllocation,
)
from uvse_api.domains.finance.contribution_programs.service import reconcile_contribution_cycle
from uvse_api.domains.finance.ledger.models import FinanceJournalBatch, FinanceJournalEntry
from uvse_api.domains.finance.merry_go_round.reversal_ledger import WALLET_REFUND_SOURCE
from uvse_api.domains.finance.merry_go_round.reversal_models import (
    MerryGoRoundAllocationReversal,
    MerryGoRoundReversalCase,
)
from uvse_api.domains.finance.merry_go_round.savings_application_models import (
    SAVINGS_RECOVERY_REFUND_SOURCE,
    MerryGoRoundSavingsRecoveryApplication,
)
from uvse_api.domains.finance.money import MAX_MINOR_UNITS
from uvse_api.domains.finance.savings.models import FinanceSavingsAccount
from uvse_api.domains.finance.savings.personal import read_personal_savings_position
from uvse_api.domains.finance.wallets.models import FinanceWallet, FinanceWalletBalance
from uvse_api.domains.organizations.service import SqlOrganizationAuthority

_PRIOR_WALLET_PAYMENT = 12_345
_SAVINGS_PAYMENT = 37_655
_ORIGINAL_SAVINGS = 40_000


def _savings_mandate(setup: Setup, engine: Engine, case: RecoveryFixture) -> tuple[UUID, UUID]:
    with Session(engine) as session, session.begin():
        _fund_synthetic_personal_wallet(
            session, identity_id=case.actor[1], amount_minor=_ORIGINAL_SAVINGS
        )
    deposited = setup.client.post(
        "/api/v1/client/finance/personal-savings/funding",
        headers=_key(case.actor),
        json={"amount_minor": _ORIGINAL_SAVINGS, "wallet_pin": "123456"},
    )
    assert deposited.status_code == 201, deposited.text
    with Session(engine) as session:
        savings_id = session.scalars(
            select(FinanceSavingsAccount.id).where(
                FinanceSavingsAccount.owner_identity_id == case.actor[1],
                FinanceSavingsAccount.purpose == "personal_savings",
            )
        ).one()
    run_mgr_recovery_notices(engine, environment="test")
    _finish_wallet_attempt(setup, engine, case)
    body = _terms(savings_id, amount=_SAVINGS_PAYMENT)
    notice = setup.client.post(f"{_path(case)}/notices", headers=_key(case.actor), json=body)
    assert notice.status_code == 201, notice.text
    published = notice.json()
    item = f"/api/v1/client/grow/merry-go-round/savings-recovery-notices/{published['inbox_id']}"
    observed = setup.client.post(f"{item}/observe", headers=case.actor[0])
    assert observed.status_code == 200, observed.text

    # Represent a fully elapsed grace period in this disposable fixture.
    with engine.begin() as connection:
        connection.execute(
            text("""
            ALTER TABLE uvse_finance_mgr_savings_recovery_notice DISABLE TRIGGER mgr_savings_recovery_notice_proof;
            ALTER TABLE uvse_notification_inbox DISABLE TRIGGER mgr_savings_recovery_inbox_keep;
        """)
        )
        connection.execute(
            text("""
            UPDATE uvse_finance_mgr_savings_recovery_notice
            SET created_at = created_at - interval '25 hours', observed_at = observed_at - interval '25 hours'
            WHERE id = :notice_id
        """),
            {"notice_id": UUID(published["notice_id"])},
        )
        connection.execute(
            text("""
            UPDATE uvse_notification_inbox SET created_at = created_at - interval '25 hours' WHERE id = :inbox_id
        """),
            {"inbox_id": UUID(published["inbox_id"])},
        )
        connection.execute(
            text("""
            ALTER TABLE uvse_finance_mgr_savings_recovery_notice ENABLE TRIGGER mgr_savings_recovery_notice_proof;
            ALTER TABLE uvse_notification_inbox ENABLE TRIGGER mgr_savings_recovery_inbox_keep;
        """)
        )

    grant = setup.client.post(
        f"{item}/mandate",
        headers=_key(case.actor),
        json={
            **body,
            "accept_terms": True,
            "terms_digest": published["terms_digest"],
            "wallet_pin": "123456",
        },
    )
    assert grant.status_code == 201, grant.text
    return savings_id, UUID(grant.json()["mandate_id"])


def _open_reversal(
    setup: Setup, cycle_id: UUID, opener: dict[str, str]
) -> tuple[str, dict[str, str]]:
    response = setup.client.post(
        f"/api/v1/admin/grow/merry-go-round-cycles/{cycle_id}/reversal-cases",
        headers=_review_key(opener),
        json={"reason_code": "approved_cancellation"},
    )
    assert response.status_code == 200, response.text
    disclosure = response.json()
    return (
        f"/api/v1/admin/grow/merry-go-round-reversal-cases/{disclosure['case_id']}",
        {"snapshot_digest": disclosure["snapshot_digest"]},
    )


@pytest.mark.postgres
@pytest.mark.parametrize("source_condition", ["available", "frozen", "principal_limit"])
def test_post_split_mgr_savings_cancellation_restores_only_the_original_funding_accounts(
    setup: Setup,
    pg_engine: Engine,
    recovery_case: RecoveryFixture,
    source_condition: Literal["available", "frozen", "principal_limit"],
) -> None:

    from uvse_api.api.journeys.finance_mgr_savings_recovery_worker import run_mgr_savings_recovery

    case = recovery_case
    savings_id, mandate_id = _savings_mandate(setup, pg_engine, case)
    opener, _ = kyc_reviewer(
        pg_engine, role="group_leader", organization_id=setup.group_id, kind="group"
    )
    group, _ = kyc_reviewer(
        pg_engine, role="group_leader", organization_id=setup.group_id, kind="group"
    )
    branch, _ = kyc_reviewer(
        pg_engine, role="branch_admin", organization_id=setup.branch_id, kind="branch"
    )
    pending_wallet, v1 = _open_reversal(setup, case.cycle_id, opener)
    approved = setup.client.post(
        f"{pending_wallet}/approve/group", headers=_review_key(group), json=v1
    )
    assert approved.status_code == 200 and approved.json()["approved_sides"] == ["group"], (
        approved.text
    )

    assert run_mgr_savings_recovery(pg_engine, application.get_settings(), limit=10) == 1
    with Session(pg_engine) as session:
        applied = session.get_one(MerryGoRoundSavingsRecoveryApplication, case.obligation_id)
        assert applied.mandate_id == mandate_id and applied.applied_minor == _SAVINGS_PAYMENT
        savings_payment_id = applied.allocation_id
        assert (
            read_personal_savings_position(session, owner_identity_id=case.actor[1]).principal_minor
            == _ORIGINAL_SAVINGS - _SAVINGS_PAYMENT
        )
        assert (
            session.get_one(FinanceWalletBalance, case.wallet_id).posted_minor
            == 25_000 - _PRIOR_WALLET_PAYMENT
        )
        assert (
            session.scalar(
                select(func.count())
                .select_from(MerryGoRoundObligationAllocation)
                .where(MerryGoRoundObligationAllocation.cycle_id == case.cycle_id)
            )
            == 1
        )

    stale = setup.client.post(
        f"{pending_wallet}/approve/branch", headers=_review_key(branch), json=v1
    )
    assert stale.status_code == 200 and stale.json()["state"] == "pending", stale.text
    assert stale.json()["blocker"] == "settlement_evidence_changed"
    url, mixed = _open_reversal(setup, case.cycle_id, opener)
    assert mixed != v1
    first = setup.client.post(f"{url}/approve/group", headers=_review_key(group), json=mixed)
    assert first.status_code == 200 and first.json()["state"] == "pending", first.text

    if source_condition == "frozen":
        with Session(pg_engine) as session, session.begin():
            session.get_one(FinanceSavingsAccount, savings_id).state = "frozen"
    wallet_after_block = 25_000 - _PRIOR_WALLET_PAYMENT
    principal_after_block = _ORIGINAL_SAVINGS - _SAVINGS_PAYMENT
    if source_condition == "principal_limit":
        ordinary_funding = MAX_MINOR_UNITS - principal_after_block
        with Session(pg_engine) as session, session.begin():
            _fund_synthetic_personal_wallet(
                session,
                identity_id=case.actor[1],
                amount_minor=ordinary_funding - wallet_after_block,
            )
        full_savings = setup.client.post(
            "/api/v1/client/finance/personal-savings/funding",
            headers=_key(case.actor),
            json={"amount_minor": ordinary_funding, "wallet_pin": "123456"},
        )
        assert full_savings.status_code == 201, full_savings.text
        wallet_after_block = 0
        principal_after_block = MAX_MINOR_UNITS

    final_key = _review_key(branch)
    final = setup.client.post(f"{url}/approve/branch", headers=final_key, json=mixed)
    assert final.status_code == 200, final.text
    if source_condition != "available":
        assert final.json()["state"] == "pending"
        assert final.json()["blocker"] == "original_savings_unavailable"
        assert final.json()["approved_sides"] == ["branch", "group"]
        with Session(pg_engine) as session:
            assert session.scalar(select(func.count()).select_from(ContributionRefund)) == 0
            assert (
                session.scalar(select(func.count()).select_from(MerryGoRoundAllocationReversal))
                == 0
            )
            assert (
                session.get_one(FinanceWalletBalance, case.wallet_id).posted_minor
                == wallet_after_block
            )
            position = read_personal_savings_position(session, owner_identity_id=case.actor[1])
            assert position.principal_minor == principal_after_block
        return

    receipt = final.json()
    assert (receipt["state"], receipt["blocker"]) == ("posted", None)
    assert (
        setup.client.post(f"{url}/approve/branch", headers=final_key, json=mixed).json() == receipt
    )
    reversal_id = UUID(receipt["case_id"])
    with Session(pg_engine) as session, session.begin():
        reversal = session.get_one(MerryGoRoundReversalCase, reversal_id)
        payments = session.scalars(
            select(ContributionPaymentAllocation).where(
                ContributionPaymentAllocation.cycle_id == case.cycle_id
            )
        ).all()
        assert len(payments) == 2
        refund_ids = []
        for payment in payments:
            refund = session.scalars(
                select(ContributionRefund).where(
                    ContributionRefund.payment_allocation_id == payment.id
                )
            ).one()
            refund_ids.append(refund.id)
            assert (
                refund.posted_at == reversal.posted_at
                and refund.amount_minor == payment.amount_minor
            )
            assert payment.refunded_minor == payment.amount_minor
            batch = session.get_one(FinanceJournalBatch, refund.journal_batch_id)
            assert batch.audit_record_id == reversal.posted_audit_id
            assert batch.source_id == refund.id
            if payment.id == savings_payment_id:
                assert batch.source_type == SAVINGS_RECOVERY_REFUND_SOURCE
                assert (
                    refund.destination_savings_account_id == savings_id
                    and refund.destination_wallet_id is None
                )
                account_ledger_id = session.get_one(
                    FinanceSavingsAccount, savings_id
                ).ledger_account_id
            else:
                assert batch.source_type == WALLET_REFUND_SOURCE
                assert (
                    refund.destination_wallet_id == case.wallet_id
                    and refund.destination_savings_account_id is None
                )
                account_ledger_id = session.get_one(FinanceWallet, case.wallet_id).ledger_account_id
            credit = session.scalars(
                select(FinanceJournalEntry).where(
                    FinanceJournalEntry.journal_batch_id == batch.id,
                    FinanceJournalEntry.direction == "credit",
                )
            ).one()
            assert (credit.account_id, credit.amount_minor) == (
                account_ledger_id,
                payment.amount_minor,
            )
            assert session.scalar(
                text("SELECT uvse_mgr_exact_reversal_refund(:case, :payment)"),
                {
                    "case": reversal_id,
                    "payment": payment.id,
                },
            )
        assert session.scalar(select(func.count()).select_from(ContributionRefund)) == 2
        assert session.scalar(select(func.count()).select_from(MerryGoRoundAllocationReversal)) == 1
        assert session.get_one(FinanceWalletBalance, case.wallet_id).posted_minor == 25_000
        assert (
            read_personal_savings_position(session, owner_identity_id=case.actor[1]).principal_minor
            == _ORIGINAL_SAVINGS
        )
        assert session.get_one(ContributionCycle, case.cycle_id).state == "cancelled"
        assert (
            reconcile_contribution_cycle(
                session, cycle_id=case.cycle_id, authority=SqlOrganizationAuthority(session)
            )
            == 0
        )

    # A subsequent access restriction preserves the historical receipt and exact ledger proof.
    with Session(pg_engine) as session, session.begin():
        session.get_one(FinanceSavingsAccount, savings_id).state = "frozen"
    assert setup.client.get(f"{url}/branch", headers=branch).json() == receipt
    with Session(pg_engine) as session:
        assert session.scalar(
            text("SELECT uvse_mgr_exact_reversal_refund(:case, :payment)"),
            {
                "case": reversal_id,
                "payment": savings_payment_id,
            },
        )
        position = read_personal_savings_position(session, owner_identity_id=case.actor[1])
        assert (position.state, position.principal_minor) == ("frozen", _ORIGINAL_SAVINGS)

    with pytest.raises(DBAPIError, match="reversal payment history is immutable"):
        with pg_engine.begin() as connection:
            connection.execute(
                text("""
                UPDATE uvse_finance_contribution_refund SET amount_minor = amount_minor - 1 WHERE id = :id
            """),
                {"id": refund_ids[0]},
            )
