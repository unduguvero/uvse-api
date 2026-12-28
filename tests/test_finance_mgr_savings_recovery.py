"""Sandbox personal savings recovery is a separate private grant."""

from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import pytest
from sqlalchemy import Engine, func, select
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session
from test_finance_group_penalty_waivers import _key
from test_finance_group_penalty_waivers import group_waiver as group_waiver
from test_finance_mgr_recovery import RecoveryFixture, _authorize
from test_finance_mgr_recovery import recovery_case as recovery_case
from test_finance_mgr_recovery_attempt import _attempt, _dispatch, _synthetic_committed_grace
from test_signup_http import Setup
from test_signup_http import setup as setup

from uvse_api.api.journeys import finance_mgr_savings_recovery
from uvse_api.api.journeys.finance_mgr_recovery_notice_worker import run_mgr_recovery_notices
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.ledger.models import FinanceJournalBatch
from uvse_api.domains.finance.ledger.service import JournalLine, ensure_account, post_journal
from uvse_api.domains.finance.merry_go_round.recovery_attempt import current_rotation_strikes
from uvse_api.domains.finance.merry_go_round.savings_recovery_models import (
    MerryGoRoundSavingsRecoveryMandate,
    MerryGoRoundSavingsRecoveryNotice,
)
from uvse_api.domains.finance.savings.models import FinanceSavingsAccount
from uvse_api.domains.notifications.inbox.models import NotificationInboxItem

pytestmark = pytest.mark.postgres


def _fund_savings(setup: Setup, engine: Engine, case: RecoveryFixture) -> UUID:
    deposited = setup.client.post(
        "/api/v1/client/finance/personal-savings/funding",
        headers=_key(case.actor),
        json={"amount_minor": 5000, "wallet_pin": "123456"},
    )
    assert deposited.status_code == 201, deposited.text
    with Session(engine) as session:
        return session.scalars(
            select(FinanceSavingsAccount.id).where(
                FinanceSavingsAccount.owner_identity_id == case.actor[1],
                FinanceSavingsAccount.purpose == "personal_savings",
            )
        ).one()


def _finish_wallet_attempt(setup: Setup, engine: Engine, case: RecoveryFixture) -> None:
    _synthetic_committed_grace(engine, case.obligation_id)
    _authorize(setup, case)
    assert _dispatch(engine) == 1
    with Session(engine) as session:
        wallet = _attempt(session, case.obligation_id)
        assert wallet.applied_minor == 12_345 and wallet.remaining_minor == 37_655


def _path(case: RecoveryFixture) -> str:
    return case.path.removesuffix("/recovery") + "/savings-recovery"


def _terms(savings_id: UUID, amount: int = 3500) -> dict[str, int | str]:
    return {
        "savings_account_id": str(savings_id),
        "maximum_minor": amount,
        "expires_at": (datetime.now(UTC) + timedelta(days=3)).isoformat(),
    }


def test_mgr_savings_notice_is_private_and_mandate_has_a_separate_24_hour_grace(
    setup: Setup,
    pg_engine: Engine,
    recovery_case: RecoveryFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    case = recovery_case
    savings_id = _fund_savings(setup, pg_engine, case)
    run_mgr_recovery_notices(pg_engine, environment="test")
    path = _path(case)
    body = _terms(savings_id)
    denied = setup.client.post(f"{path}/notices", headers=_key(case.actor), json=body)
    assert (
        denied.status_code == 409
        and denied.json()["error"]["code"] == "mgr_savings_recovery_source_unavailable"
    )
    _finish_wallet_attempt(setup, pg_engine, case)
    with Session(pg_engine) as session:
        journals = session.scalar(select(func.count()).select_from(FinanceJournalBatch))
    available = setup.client.get(path, headers=case.actor[0])
    assert available.status_code == 200, available.text
    assert available.json()["savings_account_id"] == str(savings_id)
    assert available.json()["maximum_available_minor"] == "5000"
    excessive = setup.client.post(
        f"{path}/notices", headers=_key(case.actor), json={**body, "maximum_minor": 5001}
    )
    assert (
        excessive.status_code == 409
        and excessive.json()["error"]["code"] == "mgr_savings_recovery_maximum_unavailable"
    )
    too_soon = setup.client.post(
        f"{path}/notices",
        headers=_key(case.actor),
        json={**body, "expires_at": (datetime.now(UTC) + timedelta(hours=23)).isoformat()},
    )
    assert too_soon.status_code == 409
    view = finance_mgr_savings_recovery._view
    observation_blocked = False

    def verify_uncommitted_observation(
        session: Session,
        notice: MerryGoRoundSavingsRecoveryNotice,
    ) -> finance_mgr_savings_recovery.SavingsRecoveryView:
        nonlocal observation_blocked
        if not observation_blocked:
            with pytest.raises(DBAPIError, match="separate observation"), session.begin_nested():
                notice.observed_at = datetime.now(UTC)
                session.flush()
            observation_blocked = True
        return view(session, notice)

    monkeypatch.setattr(finance_mgr_savings_recovery, "_view", verify_uncommitted_observation)
    key = _key(case.actor)
    response = setup.client.post(f"{path}/notices", headers=key, json=body)
    assert observation_blocked
    assert response.status_code == 201, response.text
    notice = response.json()
    assert notice["eligible_at"] is None and notice["mandate_id"] is None
    assert setup.client.post(f"{path}/notices", headers=key, json=body).json() == notice
    inbox = setup.client.get("/api/v1/client/notifications", headers=case.actor[0]).json()
    item = next(it for it in inbox["items"] if it["id"] == notice["inbox_id"])
    assert "your ordinary personal savings" in item["message"].lower()
    assert "KES 35.00" in item["message"]
    other = setup.client.get("/api/v1/client/notifications", headers=case.other[0]).json()
    assert all(it["id"] != notice["inbox_id"] for it in other["items"])
    path = f"/api/v1/client/grow/merry-go-round/savings-recovery-notices/{notice['inbox_id']}"
    assert setup.client.get(path, headers=case.other[0]).status_code == 404
    assert setup.client.get(path, headers=case.actor[0]).json() == notice

    observed = setup.client.post(f"{path}/observe", headers=case.actor[0])
    assert observed.status_code == 200, observed.text
    visible = observed.json()
    assert datetime.fromisoformat(visible["eligible_at"]) >= datetime.fromisoformat(
        notice["published_at"]
    ) + timedelta(hours=24)
    assert visible["mandate_id"] is None
    mandate = {
        **body,
        "accept_terms": True,
        "terms_digest": notice["terms_digest"],
        "wallet_pin": "123456",
    }
    assert (
        setup.client.post(
            f"{path}/mandate", headers=_key(case.actor), json={**mandate, "accept_terms": 1}
        ).status_code
        == 422
    )
    assert (
        setup.client.post(f"{path}/mandate", headers=_key(case.other), json=mandate).status_code
        == 404
    )
    changed = setup.client.post(
        f"{path}/mandate", headers=_key(case.actor), json={**mandate, "maximum_minor": 3499}
    )
    assert (
        changed.status_code == 409
        and changed.json()["error"]["code"] == "mgr_savings_recovery_terms_changed"
    )
    key = _key(case.actor)
    granted = setup.client.post(f"{path}/mandate", headers=key, json=mandate)
    assert granted.status_code == 201, granted.text
    authorized = granted.json()
    assert authorized["mandate_id"] and authorized["eligible_at"] == visible["eligible_at"]
    assert authorized["applied"] is False
    assert datetime.fromisoformat(authorized["eligible_at"]) > datetime.now(UTC)
    assert setup.client.post(f"{path}/mandate", headers=key, json=mandate).json() == authorized
    with (
        pytest.raises(DBAPIError, match="separate observation"),
        Session(pg_engine) as session,
        session.begin(),
    ):
        persisted = session.get_one(MerryGoRoundSavingsRecoveryNotice, UUID(notice["notice_id"]))
        persisted.observed_at = datetime.now(UTC) - timedelta(days=2)
    with (
        pytest.raises(DBAPIError, match="inbox evidence is immutable"),
        Session(pg_engine) as session,
        session.begin(),
    ):
        session.get_one(
            NotificationInboxItem, UUID(notice["inbox_id"])
        ).message = "Different notice"
    revoked = setup.client.post(
        f"{path}/mandate/revoke",
        headers=_key(case.actor),
        json={"terms_digest": notice["terms_digest"], "wallet_pin": "123456"},
    )
    assert revoked.status_code == 200, revoked.text
    assert revoked.json()["revoked_at"]
    with Session(pg_engine) as session:
        assert session.scalar(select(func.count()).select_from(FinanceJournalBatch)) == journals
        assert (
            session.scalar(select(func.count()).select_from(MerryGoRoundSavingsRecoveryMandate))
            == 1
        )
        assert (
            current_rotation_strikes(session, program_id=case.program_id, member_id=case.actor[1])
            == 1
        )


def test_mgr_savings_fallback_quarantines_unattributed_principal(
    setup: Setup,
    pg_engine: Engine,
    recovery_case: RecoveryFixture,
) -> None:
    case = recovery_case
    savings_id = _fund_savings(setup, pg_engine, case)
    run_mgr_recovery_notices(pg_engine, environment="test")
    _finish_wallet_attempt(setup, pg_engine, case)
    with Session(pg_engine) as session, session.begin():
        account = session.get_one(FinanceSavingsAccount, savings_id)
        cash = ensure_account(
            session,
            code="test:mgr-savings:cash",
            name="Synthetic cash",
            account_type="asset",
            normal_side="debit",
        )
        source = uuid4()
        audit = append_audit(
            session,
            actor_type="system",
            action="test.mgr.savings_legacy_credit",
            resource_type="finance_savings_account",
            resource_id=savings_id,
            request_id=source,
            outcome="success",
        )
        post_journal(
            session,
            source_type="test.mgr.savings_legacy_credit",
            source_id=source,
            audit_record_id=audit.id,
            lines=(
                JournalLine(cash, "debit", 1),
                JournalLine(account.ledger_account_id, "credit", 1),
            ),
        )
    attempted = setup.client.post(
        f"{_path(case)}/notices", headers=_key(case.actor), json=_terms(savings_id)
    )
    assert attempted.status_code == 409, attempted.text
    assert attempted.json()["error"]["code"] == "mgr_savings_recovery_source_unavailable"
    with Session(pg_engine) as session:
        assert (
            session.scalar(select(func.count()).select_from(MerryGoRoundSavingsRecoveryNotice)) == 0
        )
