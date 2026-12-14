"""An organization's held and independently approved wallet funding is posted once."""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from hmac import digest
from secrets import token_urlsafe
from time import monotonic, sleep
from uuid import UUID, uuid4

import pytest
from sqlalchemy import Engine, func, select
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session
from test_finance_collective_goal_plans import Case, _case
from test_finance_lending_api import _add_recent_totp_proof
from test_organization_savings_member_funding import _historical_credit
from test_signup_http import Setup, kyc_reviewer
from test_signup_http import setup as setup

from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.holds.models import FinanceHold
from uvse_api.domains.finance.ledger.models import FinanceAccount, FinanceJournalEntry
from uvse_api.domains.finance.ledger.service import ensure_account
from uvse_api.domains.finance.policies.models import (
    FinanceApprovalPolicy,
    FinanceApprovalTier,
    FinanceDebitLimitPolicy,
)
from uvse_api.domains.finance.savings.organization_wallet_funding import (
    expire_org_savings_wallet_funding,
)
from uvse_api.domains.finance.savings.organization_wallet_funding_models import (
    OrganizationSavingsWalletFunding,
    OrganizationSavingsWalletFundingDecision,
)
from uvse_api.domains.finance.savings.service import ensure_organization_savings_account
from uvse_api.domains.finance.wallets.models import FinanceWalletBalance
from uvse_api.domains.finance.wallets.service import ensure_organization_wallet
from uvse_api.domains.iam.credentials.passwords import hash_password
from uvse_api.domains.iam.persons.models import IdentityPersonBinding
from uvse_api.domains.iam.wallet_pin.models import WalletPin
from uvse_api.domains.organizations.models import AdminAssignment
from uvse_api.domains.organizations.service import SqlOrganizationAuthority

pytestmark = pytest.mark.postgres


def _headers(headers: dict[str, str]) -> dict[str, str]:
    return {**headers, "Idempotency-Key": token_urlsafe(24)}


def _policy(engine: Engine, *, ttl: int = 900, two_at: int | None = None) -> None:
    with Session(engine) as session, session.begin():
        key = "finance.organization.source_approval"
        model = FinanceApprovalPolicy
        version = (
            session.scalar(select(func.max(model.version)).where(model.policy_key == key)) or 0
        )
        policy = model(policy_key=key, version=version + 1, approval_ttl_seconds=ttl)
        session.add(policy)
        session.flush()
        if two_at is not None:
            session.add(
                FinanceApprovalTier(
                    policy_id=policy.id, minimum_amount_minor=two_at, additional_approvals=1
                )
            )
            session.flush()
        now = session.execute(select(func.clock_timestamp())).scalar_one()
        policy.state = "published"
        policy.published_at = now
        policy.effective_at = now


def _limits(engine: Engine, *, organization_limit: int) -> None:
    with Session(engine) as session, session.begin():
        audit = append_audit(
            session,
            actor_type="system",
            action="finance.test.org_savings_limits",
            resource_type="finance_debit_limit_policy",
            request_id=uuid4(),
            outcome="success",
        )
        now = session.execute(select(func.clock_timestamp())).scalar_one()
        session.add(
            FinanceDebitLimitPolicy(
                version=1,
                time_zone="Africa/Nairobi",
                member_transaction_minor=organization_limit,
                member_daily_minor=organization_limit,
                member_monthly_minor=organization_limit,
                organization_transaction_minor=organization_limit,
                organization_daily_minor=organization_limit,
                organization_monthly_minor=organization_limit,
                created_audit_id=audit.id,
                published_audit_id=audit.id,
                created_at=now,
                published_at=now,
            )
        )


def _fund_group_wallet(
    setup: Setup,
    engine: Engine,
    monkeypatch: pytest.MonkeyPatch,
    *,
    kind: str,
) -> tuple[Case, UUID, str, str]:
    case = _case(setup, engine, monkeypatch, kind=kind)
    payer = case.proposer[1]
    with Session(engine) as session, session.begin():
        authority = SqlOrganizationAuthority(session)
        scope = authority.scope(case.organization_id)
        assert scope is not None
        wallet = ensure_organization_wallet(session, scope=scope)
        _historical_credit(session, wallet.ledger_account_id, 4000)
        pin = digest(
            b"p" * 64, b"uvse.wallet-pin.v1\0" + payer.bytes + b"\0" + b"123456", "sha256"
        ).hex()
        session.add(
            WalletPin(
                user_id=payer,
                password_hash=hash_password(pin),
                pepper_version="v1",
                revision=1,
                failed_attempts=0,
            )
        )
        wallet_id = wallet.id
        if kind == "cbo":
            existing = ensure_organization_savings_account(
                session, authority=authority, organization_id=case.organization_id
            )
            _historical_credit(session, existing.ledger_account_id, 250)
    _add_recent_totp_proof(engine, case.reviewer)
    common = f"/finance/organization-savings/{case.organization_id}/funding-requests"
    return case, wallet_id, f"/api/v1/client{common}", f"/api/v1/admin{common}"


def _request(setup: Setup, path: str, case: Case, amount: int) -> dict[str, object]:
    reply = setup.client.post(
        path,
        headers=_headers(case.proposer[0]),
        json={"amount_minor": amount, "wallet_pin": "123456"},
    )
    assert reply.status_code == 201, reply.text
    payload: dict[str, object] = reply.json()
    return payload


@pytest.mark.parametrize("kind", ["group", "cbo"])
def test_same_organization_wallet_funding_uses_thresholds_holds_and_limits(
    setup: Setup,
    pg_engine: Engine,
    monkeypatch: pytest.MonkeyPatch,
    kind: str,
) -> None:
    case, wallet_id, client, admin = _fund_group_wallet(setup, pg_engine, monkeypatch, kind=kind)
    _policy(pg_engine, two_at=1500)
    _limits(pg_engine, organization_limit=2000)
    role = "group_leader" if kind == "group" else "cbo_admin"
    second, _ = kyc_reviewer(pg_engine, role=role, organization_id=case.organization_id, kind=kind)
    linked, linked_grant = kyc_reviewer(
        pg_engine, role=role, organization_id=case.organization_id, kind=kind
    )
    _add_recent_totp_proof(pg_engine, second)
    _add_recent_totp_proof(pg_engine, linked)
    _add_recent_totp_proof(pg_engine, case.wrong_reviewer)
    with Session(pg_engine) as session, session.begin():
        assignment = session.get_one(AdminAssignment, linked_grant)
        session.add(IdentityPersonBinding(identity_id=assignment.user_id, person_id=case.person_id))
    non_executive = setup.client.post(
        client,
        headers=_headers(case.alternate[0]),
        json={"amount_minor": 100, "wallet_pin": "123456"},
    )
    assert non_executive.status_code == 403, non_executive.text
    created = _request(setup, client, case, 1500)
    assert created["required_approvals"] == 2 and created["state"] == "pending"
    with Session(pg_engine) as session:
        balance = session.get_one(FinanceWalletBalance, wallet_id)
        assert (balance.posted_minor, balance.held_minor) == (4000, 1500)
    bounded = setup.client.post(
        client,
        headers=_headers(case.proposer[0]),
        json={"amount_minor": 600, "wallet_pin": "123456"},
    )
    assert bounded.status_code == 409
    assert bounded.json()["error"]["code"] == "finance_debit_daily_limit_exceeded"
    queue = setup.client.get(admin, headers=case.reviewer)
    assert queue.status_code == 200, queue.text
    assert queue.json()["items"] == [created]
    review = f"{admin}/{created['request_id']}/decisions"
    body = {"terms_sha256": created["terms_sha256"], "approve": True}
    assert (
        setup.client.post(review, headers=_headers(case.wrong_reviewer), json=body).status_code
        == 403
    )
    linked_denied = setup.client.post(review, headers=_headers(linked), json=body)
    assert linked_denied.status_code == 403
    assert linked_denied.json()["error"]["code"] == "finance_request_self_approval_denied"
    with ThreadPoolExecutor(max_workers=2) as threads:
        keys = [_headers(case.reviewer), _headers(second)]
        jobs = [threads.submit(setup.client.post, review, headers=key, json=body) for key in keys]
        outcomes = [job.result(timeout=12) for job in jobs]
    assert all(outcome.status_code == 200 for outcome in outcomes), [
        outcome.text for outcome in outcomes
    ]
    assert sorted(outcome.json()["state"] for outcome in outcomes) == ["pending", "posted"]
    posted = next(outcome.json() for outcome in outcomes if outcome.json()["state"] == "posted")
    assert setup.client.post(review, headers=keys[1], json=body).json() == posted
    own = setup.client.get(f"{client}/{created['request_id']}", headers=case.proposer[0])
    assert own.status_code == 200 and own.json() == posted

    still_limited = setup.client.post(
        client,
        headers=_headers(case.proposer[0]),
        json={"amount_minor": 600, "wallet_pin": "123456"},
    )
    assert still_limited.status_code == 409
    assert still_limited.json()["error"]["code"] == "finance_debit_daily_limit_exceeded"
    other = _request(setup, client, case, 500)
    cancelled = setup.client.post(
        f"{client}/{other['request_id']}/cancel", headers=case.proposer[0]
    )
    assert cancelled.status_code == 200 and cancelled.json()["state"] == "cancelled"
    member_statement = setup.client.get(
        f"/api/v1/admin/finance/organizations/{case.organization_id}/savings",
        headers=case.reviewer,
    )
    assert member_statement.status_code == 200, member_statement.text
    assert member_statement.json()["posted_minor"] == ("1750" if kind == "cbo" else "1500")
    with Session(pg_engine) as session:
        row = session.get_one(OrganizationSavingsWalletFunding, UUID(str(created["request_id"])))
        assert session.get_one(FinanceHold, row.hold_id).state == "consumed"
        balance = session.get_one(FinanceWalletBalance, wallet_id)
        assert (balance.posted_minor, balance.held_minor) == (2500, 0)
        assert (
            session.scalar(
                select(func.count()).select_from(OrganizationSavingsWalletFundingDecision)
            )
            == 2
        )
        ledger = session.get_one(FinanceAccount, row.savings_ledger_id)
        expected = (
            f"finance:mgr:savings:{case.organization_id}"
            if kind == "cbo"
            else f"finance:savings:group_savings:{case.organization_id}"
        )
        assert ledger.code == expected
        entries = set(
            session.execute(
                select(
                    FinanceJournalEntry.account_id,
                    FinanceJournalEntry.direction,
                    FinanceJournalEntry.amount_minor,
                ).where(FinanceJournalEntry.journal_batch_id == row.journal_id)
            )
        )
        assert entries == {
            (row.source_ledger_id, "debit", 1500),
            (row.savings_ledger_id, "credit", 1500),
        }
    with (
        pytest.raises(DBAPIError, match="exact two entries and receipt"),
        Session(pg_engine) as session,
        session.begin(),
    ):
        account = ensure_account(
            session,
            code="test:org-savings:unrelated",
            name="Synthetic unrelated account",
            account_type="asset",
            normal_side="debit",
        )
        session.add(
            FinanceJournalEntry(
                journal_batch_id=UUID(posted["journal_batch_id"]),
                line_number=3,
                account_id=account,
                direction="credit",
                amount_minor=1,
            )
        )


def test_org_wallet_savings_policy_drift_and_expiry_release_reservations(
    setup: Setup,
    pg_engine: Engine,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    case, wallet_id, client, admin = _fund_group_wallet(setup, pg_engine, monkeypatch, kind="group")
    _policy(pg_engine, ttl=8)
    created = _request(setup, client, case, 200)
    _policy(pg_engine, ttl=20)
    review = f"{admin}/{created['request_id']}/decisions"
    changed = setup.client.post(
        review,
        headers=_headers(case.reviewer),
        json={"terms_sha256": created["terms_sha256"], "approve": True},
    )
    assert changed.status_code == 409
    assert changed.json()["error"]["code"] == "finance_org_savings_funding_policy_changed"
    ends = datetime.fromisoformat(str(created["expires_at"]))
    timeout = monotonic() + 17
    while True:
        with pg_engine.connect() as connection:
            now = connection.execute(select(func.clock_timestamp())).scalar_one()
        if now >= ends:
            break
        assert monotonic() < timeout
        sleep(0.05)
    assert expire_org_savings_wallet_funding(pg_engine) == 1
    assert expire_org_savings_wallet_funding(pg_engine) == 0
    own = setup.client.get(f"{client}/{created['request_id']}", headers=case.proposer[0])
    assert own.status_code == 200 and own.json()["state"] == "expired"
    with Session(pg_engine) as session:
        row = session.get_one(OrganizationSavingsWalletFunding, UUID(str(created["request_id"])))
        assert session.get_one(FinanceHold, row.hold_id).state == "expired"
        balance = session.get_one(FinanceWalletBalance, wallet_id)
        assert (balance.posted_minor, balance.held_minor) == (4000, 0)
