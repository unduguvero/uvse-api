"""Savings recovery is a partial application with same-source restoration."""

from secrets import token_urlsafe
from uuid import UUID

import pytest
from sqlalchemy import Engine, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session
from test_finance_group_penalty_waivers import _key
from test_finance_group_penalty_waivers import group_waiver as group_waiver
from test_finance_lending_api import _add_recent_totp_proof
from test_finance_mgr_recovery import RecoveryFixture
from test_finance_mgr_recovery import recovery_case as recovery_case
from test_finance_mgr_savings_recovery import _finish_wallet_attempt, _fund_savings, _path, _terms
from test_signup_http import Setup, kyc_reviewer
from test_signup_http import setup as setup

from uvse_api.api.journeys import application
from uvse_api.api.journeys.finance_mgr_recovery_notice_worker import run_mgr_recovery_notices
from uvse_api.api.journeys.finance_mgr_savings_recovery_worker import run_mgr_savings_recovery
from uvse_api.domains.finance.contribution_programs.models import ContributionRefund
from uvse_api.domains.finance.merry_go_round.recovery_attempt import current_rotation_strikes
from uvse_api.domains.finance.merry_go_round.savings_application_models import (
    MerryGoRoundSavingsRecoveryApplication,
)


def _committed_grace_elapsed(engine: Engine, notice_id: UUID, inbox_id: UUID) -> None:
    with engine.begin() as connection:
        connection.execute(
            text("""
            ALTER TABLE uvse_finance_mgr_savings_recovery_notice DISABLE TRIGGER mgr_savings_recovery_notice_proof;
            ALTER TABLE uvse_notification_inbox DISABLE TRIGGER mgr_savings_recovery_inbox_keep;
        """)
        )
        connection.execute(
            text("""
            UPDATE uvse_finance_mgr_savings_recovery_notice SET
                created_at = created_at - interval '25 hours', observed_at = observed_at - interval '25 hours'
            WHERE id = :id
        """),
            {"id": notice_id},
        )
        connection.execute(
            text("""
            UPDATE uvse_notification_inbox SET created_at = created_at - interval '25 hours' WHERE id = :id
        """),
            {"id": inbox_id},
        )
        connection.execute(
            text("""
            ALTER TABLE uvse_finance_mgr_savings_recovery_notice ENABLE TRIGGER mgr_savings_recovery_notice_proof;
            ALTER TABLE uvse_notification_inbox ENABLE TRIGGER mgr_savings_recovery_inbox_keep;
        """)
        )


@pytest.mark.postgres
def test_partial_savings_application_and_presplit_restoration(
    setup: Setup, pg_engine: Engine, recovery_case: RecoveryFixture
) -> None:
    case = recovery_case
    account_id = _fund_savings(setup, pg_engine, case)
    run_mgr_recovery_notices(pg_engine, environment="test")
    _finish_wallet_attempt(setup, pg_engine, case)
    requested = _terms(account_id, amount=3500)
    opened = setup.client.post(f"{_path(case)}/notices", headers=_key(case.actor), json=requested)
    assert opened.status_code == 201, opened.text
    notice = opened.json()
    inbox = f"/api/v1/client/grow/merry-go-round/savings-recovery-notices/{notice['inbox_id']}"
    assert run_mgr_savings_recovery(pg_engine, application.get_settings(), limit=10) == 0
    assert setup.client.get(inbox, headers=case.actor[0]).json()["eligible_at"] is not None
    _committed_grace_elapsed(pg_engine, UUID(notice["notice_id"]), UUID(notice["inbox_id"]))
    accepted = setup.client.post(
        f"{inbox}/mandate",
        headers=_key(case.actor),
        json={
            **requested,
            "accept_terms": True,
            "terms_digest": notice["terms_digest"],
            "wallet_pin": "123456",
        },
    )
    assert accepted.status_code == 201, accepted.text
    assert run_mgr_savings_recovery(pg_engine, application.get_settings(), limit=10) == 1
    assert run_mgr_savings_recovery(pg_engine, application.get_settings(), limit=10) == 0
    with Session(pg_engine) as session:
        paid = session.get_one(MerryGoRoundSavingsRecoveryApplication, case.obligation_id)
        assert paid.applied_minor == 3500 and paid.savings_account_id == account_id
        allocation_id = paid.allocation_id
        assert (
            current_rotation_strikes(session, program_id=case.program_id, member_id=case.actor[1])
            == 1
        )
    with pytest.raises(DBAPIError, match="refund counter requires its exact posted restoration"):
        with pg_engine.begin() as connection:
            connection.execute(
                text("""
                UPDATE uvse_finance_contribution_payment_allocation
                SET refunded_minor = 3500 WHERE id = :id
            """),
                {"id": allocation_id},
            )
    savings = "/api/v1/client/finance/personal-savings"
    reduced = setup.client.get(savings, headers=case.actor[0])
    assert reduced.status_code == 200, reduced.text
    assert reduced.json()["principal_minor"] == "1500"
    assert "mgr_recovery" in [line["movement"] for line in reduced.json()["items"]]
    history = setup.client.get(case.path, headers=case.actor[0]).json()
    assert history["attempt"]["remaining_minor"] == "37655"
    assert history["outstanding_minor"] == "34155"

    group, _ = kyc_reviewer(
        pg_engine, role="group_leader", organization_id=setup.group_id, kind="group"
    )
    branch, _ = kyc_reviewer(
        pg_engine, role="branch_admin", organization_id=setup.branch_id, kind="branch"
    )
    for admin in (group, branch):
        _add_recent_totp_proof(pg_engine, admin)
    audit = setup.client.get(
        "/api/v1/admin/audit",
        headers=branch,
        params={"organization_id": str(setup.group_id)},
    )
    assert audit.status_code == 200, audit.text
    assert all(
        event["resource_type"] != "mgr_savings_recovery_application"
        and event["details"].get("purpose") != "merry_go_round_savings_recovery"
        for event in audit.json()["events"]
    )
    refunds = setup.client.post(
        f"/api/v1/admin/grow/contribution-cycles/{case.cycle_id}/refunds",
        headers={**group, "Idempotency-Key": token_urlsafe(24)},
    )
    assert refunds.status_code == 200, refunds.text
    for pending in refunds.json():
        for reviewer, role in ((group, "owner_admin"), (branch, "branch_custodian")):
            approval = setup.client.post(
                f"/api/v1/admin/grow/contribution-refunds/{pending['record_id']}/approve/{role}",
                headers={**reviewer, "Idempotency-Key": token_urlsafe(24)},
            )
            assert approval.status_code == 200, approval.text
    restored = setup.client.get(savings, headers=case.actor[0])
    assert restored.status_code == 200, restored.text
    assert restored.json()["principal_minor"] == "5000"
    assert "mgr_recovery_refund" in [line["movement"] for line in restored.json()["items"]]
    with Session(pg_engine) as session:
        restoration = session.scalars(
            select(ContributionRefund).where(
                ContributionRefund.destination_savings_account_id == account_id
            )
        ).one()
        assert (
            restoration.state == "posted"
            and restoration.destination_wallet_id is None
            and restoration.amount_minor == 3500
        )
        restoration_id = restoration.id
    with pytest.raises(DBAPIError, match="original savings restoration record is immutable"):
        with pg_engine.begin() as connection:
            connection.execute(
                text("DELETE FROM uvse_finance_contribution_refund WHERE id = :id"),
                {"id": restoration_id},
            )
    with pytest.raises(DBAPIError, match="original savings restoration record is immutable"):
        with pg_engine.begin() as connection:
            connection.execute(text("TRUNCATE uvse_finance_contribution_refund CASCADE"))
