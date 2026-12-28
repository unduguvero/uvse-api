"""An organization's held and independently approved wallet funding is posted once."""

from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
from hmac import digest
from secrets import token_urlsafe
from threading import Event
from time import monotonic, sleep
from uuid import UUID, uuid4

import pytest
from pydantic import JsonValue
from sqlalchemy import Engine, func, select
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session
from test_finance_collective_goal_plans import Case, _case
from test_finance_lending_api import _add_recent_totp_proof
from test_merry_go_round_reversal import _funded_turn
from test_organization_savings_member_funding import _historical_credit
from test_signup_http import Setup, _fund_synthetic_personal_wallet, kyc_reviewer
from test_signup_http import setup as setup

from uvse_api.api.journeys import finance_organization_savings_wallet_funding as movements
from uvse_api.api.journeys.finance_organization_savings_notices import notify_savings_termination
from uvse_api.api.journeys.finance_requests import RequestWorkflow
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.contribution_programs.models import MerryGoRoundObligationAllocation
from uvse_api.domains.finance.holds.models import FinanceHold
from uvse_api.domains.finance.holds.service import release_hold
from uvse_api.domains.finance.ledger.models import FinanceAccount, FinanceJournalEntry
from uvse_api.domains.finance.ledger.service import JournalLine, ensure_account, post_journal
from uvse_api.domains.finance.policies.debit_limits import lock_wallet_debit_admission
from uvse_api.domains.finance.policies.models import (
    FinanceApprovalPolicy,
    FinanceApprovalTier,
    FinanceDebitLimitPolicy,
)
from uvse_api.domains.finance.savings.organization_wallet_funding import (
    expire_org_savings_wallet_funding,
)
from uvse_api.domains.finance.savings.organization_wallet_funding_models import (
    OrganizationSavingsWalletMovement,
    OrganizationSavingsWalletMovementDecision,
)
from uvse_api.domains.finance.savings.service import ensure_organization_savings_account
from uvse_api.domains.finance.wallets.models import FinanceWalletBalance
from uvse_api.domains.finance.wallets.service import ensure_organization_wallet
from uvse_api.domains.iam.contracts import Audience, AuthenticatedActor
from uvse_api.domains.iam.credentials.passwords import hash_password
from uvse_api.domains.iam.mfa.models import MfaSessionProof
from uvse_api.domains.iam.persons.models import IdentityPersonBinding
from uvse_api.domains.iam.sessions.service import resolve_token, revoke_own_session
from uvse_api.domains.iam.wallet_pin.models import WalletPin
from uvse_api.domains.notifications.inbox.models import NotificationInboxItem
from uvse_api.domains.organizations.models import AdminAssignment, Membership
from uvse_api.domains.organizations.service import SqlOrganizationAuthority
from uvse_api.infrastructure.idempotency.service import StoredResult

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
        row = session.get_one(OrganizationSavingsWalletMovement, UUID(str(created["request_id"])))
        approver_ids = set(
            session.scalars(
                select(OrganizationSavingsWalletMovementDecision.reviewer_id).where(
                    OrganizationSavingsWalletMovementDecision.request_id == row.id
                )
            )
        )
        notices = session.execute(
            select(
                NotificationInboxItem.recipient_id,
                NotificationInboxItem.audience,
                NotificationInboxItem.notice_kind,
                NotificationInboxItem.audit_record_id,
            ).where(NotificationInboxItem.resource_id == row.id)
        ).all()
        assert len(notices) == 4
        assert set(notices) == {
            (
                case.proposer[1],
                "client",
                "finance.transfer.request_submitted",
                row.request_audit_id,
            ),
            (case.proposer[1], "client", "finance.transfer.posted", row.final_audit_id),
            *(
                (approver, "admin", "finance.transfer.approval_requested", row.request_audit_id)
                for approver in approver_ids
            ),
        }
        cancelled_notice = session.scalars(
            select(NotificationInboxItem).where(
                NotificationInboxItem.resource_id == UUID(str(other["request_id"])),
                NotificationInboxItem.notice_kind == "finance.transfer.cancelled",
            )
        ).one()
        assert cancelled_notice.recipient_id == case.proposer[1]
        assert cancelled_notice.audience == "client"
        assert session.get_one(FinanceHold, row.hold_id).state == "consumed"
        balance = session.get_one(FinanceWalletBalance, wallet_id)
        assert (balance.posted_minor, balance.held_minor) == (2500, 0)
        assert (
            session.scalar(
                select(func.count()).select_from(OrganizationSavingsWalletMovementDecision)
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
            (row.wallet_ledger_id, "debit", 1500),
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
    assert expire_org_savings_wallet_funding(pg_engine, notify=notify_savings_termination) == 1
    assert expire_org_savings_wallet_funding(pg_engine, notify=notify_savings_termination) == 0
    own = setup.client.get(f"{client}/{created['request_id']}", headers=case.proposer[0])
    assert own.status_code == 200 and own.json()["state"] == "expired"
    with Session(pg_engine) as session:
        row = session.get_one(OrganizationSavingsWalletMovement, UUID(str(created["request_id"])))
        notice = session.scalars(
            select(NotificationInboxItem).where(
                NotificationInboxItem.resource_id == row.id,
                NotificationInboxItem.notice_kind == "finance.transfer.expired",
            )
        ).one()
        assert notice.recipient_id == case.proposer[1] and notice.audience == "client"
        assert notice.audit_record_id == row.final_audit_id
        assert session.get_one(FinanceHold, row.hold_id).state == "expired"
        balance = session.get_one(FinanceWalletBalance, wallet_id)
        assert (balance.posted_minor, balance.held_minor) == (4000, 0)


def _review(setup: Setup, admin: str, case: Case, request: dict[str, object]) -> dict[str, object]:
    reply = setup.client.post(
        f"{admin}/{request['request_id']}/decisions",
        headers=_headers(case.reviewer),
        json={"terms_sha256": request["terms_sha256"], "approve": True},
    )
    assert reply.status_code == 200, reply.text
    body: dict[str, object] = reply.json()
    return body


def _reverse_protected_mgr_turn(setup: Setup, engine: Engine, cycle_id: UUID) -> None:
    opener, _ = kyc_reviewer(
        engine, role="group_leader", organization_id=setup.group_id, kind="group"
    )
    group, _ = kyc_reviewer(
        engine, role="group_leader", organization_id=setup.group_id, kind="group"
    )
    branch, _ = kyc_reviewer(
        engine, role="branch_admin", organization_id=setup.branch_id, kind="branch"
    )
    root = "/api/v1/admin/grow"
    opened = setup.client.post(
        f"{root}/merry-go-round-cycles/{cycle_id}/reversal-cases",
        json={"reason_code": "approved_cancellation"},
        headers=_headers(opener),
    )
    assert opened.status_code == 200, opened.text
    case = opened.json()
    for side, actor in (("group", group), ("branch", branch)):
        result = setup.client.post(
            f"{root}/merry-go-round-reversal-cases/{case['case_id']}/approve/{side}",
            json={"snapshot_digest": case["snapshot_digest"]},
            headers=_headers(actor),
        )
        assert result.status_code == 200, result.text
    assert result.json()["state"] == "posted", result.text


@pytest.mark.parametrize("kind", ["group", "cbo"])
def test_withdrawal_reserves_proven_ordinary_credits_and_preserves_protected_custody(
    setup: Setup,
    pg_engine: Engine,
    monkeypatch: pytest.MonkeyPatch,
    kind: str,
) -> None:
    case, wallet_id, funding_client, funding_admin = _fund_group_wallet(
        setup, pg_engine, monkeypatch, kind=kind
    )
    _policy(pg_engine)
    _limits(pg_engine, organization_limit=1400)
    mgr_cycle_id = _funded_turn(setup, pg_engine, complete=False)[0] if kind == "cbo" else None
    protected_minor = 250 if kind == "cbo" else 0
    with Session(pg_engine) as session, session.begin():
        if mgr_cycle_id is not None:
            allocation = session.scalars(
                select(MerryGoRoundObligationAllocation).where(
                    MerryGoRoundObligationAllocation.cycle_id == mgr_cycle_id
                )
            ).one()
            protected_minor += allocation.cbo_savings_minor
        payer_wallet_id = _fund_synthetic_personal_wallet(
            session, identity_id=case.proposer[1], amount_minor=500
        )
    funded = _review(setup, funding_admin, case, _request(setup, funding_client, case, 1000))
    assert funded["state"] == "posted"
    root = funding_client.removesuffix("/funding-requests")
    terms = setup.client.get(f"{root}/member-funding", headers=case.proposer[0])
    assert terms.status_code == 200, terms.text
    contribution = setup.client.post(
        f"{root}/member-contributions",
        headers=_headers(case.proposer[0]),
        json={
            "amount_minor": 300,
            "wallet_pin": "123456",
            "accepts_organization_ownership": True,
            "disclosure_sha256": terms.json()["disclosure_sha256"],
        },
    )
    assert contribution.status_code == 201, contribution.text
    client = f"{root}/withdrawal-requests"
    admin = funding_admin.replace("funding-requests", "withdrawal-requests")
    too_much = setup.client.post(
        client,
        headers=_headers(case.proposer[0]),
        json={"amount_minor": 1301, "wallet_pin": "123456"},
    )
    assert too_much.status_code == 409 and too_much.json()["error"]["code"] == (
        "finance_organization_savings_unencumbered_balance_required"
    )
    with ThreadPoolExecutor(max_workers=2) as threads:
        jobs = [
            threads.submit(
                setup.client.post,
                client,
                headers=_headers(case.proposer[0]),
                json={"amount_minor": 1300, "wallet_pin": "123456"},
            )
            for _ in range(2)
        ]
        results = [job.result(timeout=12) for job in jobs]
    assert sorted(reply.status_code for reply in results) == [201, 409]
    first = next(reply.json() for reply in results if reply.status_code == 201)
    cancelled = setup.client.post(
        f"{client}/{first['request_id']}/cancel",
        headers=case.proposer[0],
    )
    assert cancelled.status_code == 200 and cancelled.json()["state"] == "cancelled"
    reserved = _request(setup, client, case, 1300)
    assert reserved["state"] == "pending" and reserved["movement"] == "withdrawal"
    conflict = setup.client.post(
        client,
        headers=_headers(case.proposer[0]),
        json={"amount_minor": 1, "wallet_pin": "123456"},
    )
    assert conflict.status_code == 409
    with Session(pg_engine) as session:
        row = session.get_one(OrganizationSavingsWalletMovement, UUID(str(reserved["request_id"])))
        assert row.hold_id is None and row.debit_limit_policy_id is None
        assert session.get_one(FinanceWalletBalance, wallet_id).posted_minor == 3000
    review_path = f"{admin}/{reserved['request_id']}/decisions"
    review_body = {"terms_sha256": reserved["terms_sha256"], "approve": True}
    _add_recent_totp_proof(pg_engine, case.wrong_reviewer)
    assert (
        setup.client.post(
            review_path, headers=_headers(case.wrong_reviewer), json=review_body
        ).status_code
        == 403
    )
    review_key = _headers(case.reviewer)
    review = setup.client.post(review_path, headers=review_key, json=review_body)
    assert review.status_code == 200, review.text
    posted = review.json()
    assert posted["state"] == "posted"
    assert setup.client.post(review_path, headers=review_key, json=review_body).json() == posted
    history = setup.client.get(client, headers=case.proposer[0], params={"limit": 1})
    assert history.status_code == 200, history.text
    assert history.headers["cache-control"] == "no-store"
    cursor = {"after": posted["request_id"]}
    assert history.json() == {"items": [posted], "next_after": cursor["after"]}
    older = setup.client.get(client, headers=case.proposer[0], params={**cursor, "limit": 1})
    assert older.status_code == 200, older.text
    assert older.json() == {"items": [cancelled.json()], "next_after": None}
    assert setup.client.get(client, headers=case.secretary[0]).json() == {
        "items": [],
        "next_after": None,
    }
    wrong_requester = setup.client.get(client, headers=case.secretary[0], params=cursor)
    assert wrong_requester.status_code == 422, wrong_requester.text
    assert wrong_requester.headers["cache-control"] == "no-store"
    assert wrong_requester.json()["error"]["code"] == "finance_org_savings_funding_cursor_invalid"
    wrong_movement = setup.client.get(
        client, headers=case.proposer[0], params={"after": str(funded["request_id"])}
    )
    assert wrong_movement.status_code == 422, wrong_movement.text
    other_org = setup.cbo_id if kind == "group" else setup.group_id
    wrong_scope = setup.client.get(
        f"/api/v1/client/finance/organization-savings/{other_org}/withdrawal-requests",
        headers=case.proposer[0],
        params=cursor,
    )
    assert wrong_scope.status_code == (422 if kind == "group" else 404), wrong_scope.text
    assert setup.client.get(client, headers=case.reviewer).status_code == 401
    receipt_id = contribution.json()["contribution_id"]
    own_receipt = setup.client.get(
        f"{root}/member-contributions/{receipt_id}", headers=case.proposer[0]
    )
    assert own_receipt.json() == contribution.json()
    statement = setup.client.get(
        f"/api/v1/admin/finance/organizations/{case.organization_id}/savings", headers=case.reviewer
    )
    assert statement.status_code == 200, statement.text
    assert statement.json()["posted_minor"] == str(protected_minor)
    assert str(case.proposer[1]) not in statement.text
    with Session(pg_engine) as session:
        row = session.get_one(OrganizationSavingsWalletMovement, UUID(str(reserved["request_id"])))
        notice = session.scalars(
            select(NotificationInboxItem).where(
                NotificationInboxItem.resource_id == row.id,
                NotificationInboxItem.notice_kind == "finance.transfer.posted",
            )
        ).one()
        assert notice.recipient_id == case.proposer[1] and notice.audience == "client"
        assert notice.audit_record_id == row.final_audit_id
        assert session.get_one(FinanceWalletBalance, wallet_id).posted_minor == 4300
        assert session.get_one(FinanceWalletBalance, payer_wallet_id).posted_minor == 200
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
            (row.savings_ledger_id, "debit", 1300),
            (row.wallet_ledger_id, "credit", 1300),
        }
    if mgr_cycle_id is not None:
        _reverse_protected_mgr_turn(setup, pg_engine, mgr_cycle_id)
        final_statement = setup.client.get(
            f"/api/v1/admin/finance/organizations/{case.organization_id}/savings",
            headers=case.reviewer,
        )
        assert final_statement.json()["posted_minor"] == "250"
    after_post = setup.client.post(
        client,
        headers=_headers(case.proposer[0]),
        json={"amount_minor": 1, "wallet_pin": "123456"},
    )
    assert after_post.status_code == 409 and after_post.json()["error"]["code"] == (
        "finance_organization_savings_unencumbered_balance_required"
    )
    pending = _request(setup, funding_client, case, 400)
    assert pending["state"] == "pending"
    restored = setup.client.get(funding_client, headers=case.proposer[0])
    assert restored.status_code == 200, restored.text
    assert restored.json() == {"items": [pending, funded], "next_after": None}
    cap_exhausted = setup.client.post(
        funding_client,
        headers=_headers(case.proposer[0]),
        json={"amount_minor": 1, "wallet_pin": "123456"},
    )
    assert cap_exhausted.status_code == 409
    assert cap_exhausted.json()["error"]["code"] == "finance_debit_daily_limit_exceeded"
    if kind == "group":
        with Session(pg_engine) as session, session.begin():
            membership = session.get_one(Membership, case.proposer[2])
            membership.group_id = None
            membership.group_parent_id = None
        assert setup.client.get(funding_client, headers=case.proposer[0]).status_code == 404
        assert (
            setup.client.get(
                f"{funding_client}/{pending['request_id']}", headers=case.proposer[0]
            ).status_code
            == 404
        )


def test_unknown_savings_debit_blocks_withdrawal_settlement(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    case, wallet_id, funding_client, funding_admin = _fund_group_wallet(
        setup, pg_engine, monkeypatch, kind="cbo"
    )
    _policy(pg_engine)
    funded = _review(setup, funding_admin, case, _request(setup, funding_client, case, 1000))
    client = funding_client.replace("funding-requests", "withdrawal-requests")
    admin = funding_admin.replace("funding-requests", "withdrawal-requests")
    pending = _request(setup, client, case, 100)
    with Session(pg_engine) as session, session.begin():
        movement = session.get_one(
            OrganizationSavingsWalletMovement, UUID(str(funded["request_id"]))
        )
        unrelated = ensure_account(
            session,
            code="test:savings:unrelated",
            name="Unknown savings history",
            account_type="liability",
            normal_side="credit",
        )
        reference = uuid4()
        audit = append_audit(
            session,
            actor_type="system",
            action="finance.test.collective.savings",
            resource_type="finance_savings_account",
            request_id=reference,
            outcome="success",
        )
        post_journal(
            session,
            source_type="test.collective.savings",
            source_id=reference,
            audit_record_id=audit.id,
            lines=(
                JournalLine(movement.savings_ledger_id, "debit", 1),
                JournalLine(unrelated, "credit", 1),
            ),
        )
    result = setup.client.post(
        f"{admin}/{pending['request_id']}/decisions",
        headers=_headers(case.reviewer),
        json={"terms_sha256": pending["terms_sha256"], "approve": True},
    )
    assert result.status_code == 409, result.text
    assert result.json()["error"]["code"] == "finance_organization_savings_reconciliation_required"
    own = setup.client.get(f"{client}/{pending['request_id']}", headers=case.proposer[0])
    assert own.json()["state"] == "pending" and own.json()["completed_approvals"] == 0
    with Session(pg_engine) as session:
        assert session.get_one(FinanceWalletBalance, wallet_id).posted_minor == 3000


def test_contended_finance_wallet_admission_releases_savings_locks(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    case, wallet_id, client, admin = _fund_group_wallet(setup, pg_engine, monkeypatch, kind="group")
    _policy(pg_engine)
    pending = _request(setup, client, case, 100)
    review = f"{admin}/{pending['request_id']}/decisions"
    review_body = {"terms_sha256": pending["terms_sha256"], "approve": True}
    review_headers = _headers(case.reviewer)
    with ThreadPoolExecutor(max_workers=1) as workers:
        with Session(pg_engine) as other, other.begin():
            lock_wallet_debit_admission(other, wallet_id)
            for url, headers, body in (
                (client, _headers(case.proposer[0]), {"amount_minor": 50, "wallet_pin": "123456"}),
                (review, review_headers, review_body),
            ):
                future = workers.submit(setup.client.post, url, headers=headers, json=body)
                busy = future.result(timeout=5)
                assert busy.status_code == 409, busy.text
                assert busy.json()["error"]["code"] == "finance_org_savings_wallet_busy"
        with Session(pg_engine) as publisher, publisher.begin():
            publisher.execute(select(func.pg_advisory_xact_lock(movements._FINANCE_POLICY_LOCK)))
            future = workers.submit(
                setup.client.post, review, headers=review_headers, json=review_body
            )
            busy = future.result(timeout=5)
            assert busy.status_code == 409, busy.text
            assert busy.json()["error"]["code"] == "finance_org_savings_policy_busy"
    original = setup.client.get(f"{client}/{pending['request_id']}", headers=case.proposer[0])
    assert original.json()["state"] == "pending" and original.json()["completed_approvals"] == 0
    retried = setup.client.post(review, headers=review_headers, json=review_body)
    assert retried.status_code == 200 and retried.json()["state"] == "posted"


def test_savings_cancellation_rechecks_revocation_after_waiting_for_request(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    case, wallet_id, client, _ = _fund_group_wallet(setup, pg_engine, monkeypatch, kind="group")
    _policy(pg_engine)
    created = _request(setup, client, case, 100)
    request_id = UUID(str(created["request_id"]))
    entered = Event()
    original = movements._actor

    def observe_actor(workflow: RequestWorkflow, audience: Audience) -> AuthenticatedActor:
        actor = original(workflow, audience)
        entered.set()
        return actor

    monkeypatch.setattr(movements, "_actor", observe_actor)
    with ThreadPoolExecutor(max_workers=1) as workers:
        with Session(pg_engine) as locker, locker.begin():
            locker.get_one(OrganizationSavingsWalletMovement, request_id, with_for_update=True)
            future = workers.submit(
                setup.client.post, f"{client}/{request_id}/cancel", headers=case.proposer[0]
            )
            assert entered.wait(timeout=5)
            with Session(pg_engine) as revoker, revoker.begin():
                bearer = case.proposer[0]["Authorization"].partition(" ")[2]
                actor = resolve_token(revoker, bearer, expected_audience=Audience.CLIENT)
                assert actor is not None
                assert revoke_own_session(
                    revoker, actor, session_id=actor.session_id, request_id=uuid4()
                )
        denied = future.result(timeout=5)
    assert denied.status_code == 401, denied.text
    assert denied.json()["error"]["code"] == "authentication_required"
    with Session(pg_engine) as session:
        pending = session.get_one(OrganizationSavingsWalletMovement, request_id)
        assert pending.state == "pending" and pending.final_audit_id is None
        assert session.get_one(FinanceWalletBalance, wallet_id).held_minor == 100


@pytest.mark.parametrize(
    ("verdict", "violation"),
    [("approved", "completed quorum"), ("declined", "exact terminal request")],
)
def test_savings_database_requires_atomic_final_decision(
    setup: Setup,
    pg_engine: Engine,
    monkeypatch: pytest.MonkeyPatch,
    verdict: str,
    violation: str,
) -> None:
    case, _, client, _ = _fund_group_wallet(setup, pg_engine, monkeypatch, kind="group")
    _policy(pg_engine)
    created = _request(setup, client, case, 100)
    request_id = UUID(str(created["request_id"]))
    with (
        pytest.raises(DBAPIError, match=violation),
        Session(pg_engine) as session,
        session.begin(),
    ):
        assignment = session.scalars(
            select(AdminAssignment).where(
                AdminAssignment.organization_id == case.organization_id,
                AdminAssignment.role == "group_leader",
            )
        ).one()
        audit = append_audit(
            session,
            actor_type="user",
            actor_id=assignment.user_id,
            action="finance.savings.organization.wallet_movement_reviewed",
            resource_type=movements.FUNDING_RESOURCE,
            resource_id=request_id,
            scope_id=case.organization_id,
            request_id=uuid4(),
            outcome="success",
            details={
                "terms_sha256": f"sha256:{created['terms_sha256']}",
                "assignment_id": str(assignment.id),
                "state": verdict,
            },
        )
        session.add(
            OrganizationSavingsWalletMovementDecision(
                id=uuid4(),
                request_id=request_id,
                reviewer_id=assignment.user_id,
                assignment_id=assignment.id,
                decision=verdict,
                reason="Synthetic decision evidence" if verdict == "declined" else None,
                audit_id=audit.id,
                decided_at=session.execute(select(func.clock_timestamp())).scalar_one(),
            )
        )


def test_savings_database_rejects_unlinked_hold_finalization_and_projection_change(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    case, wallet_id, client, _ = _fund_group_wallet(setup, pg_engine, monkeypatch, kind="group")
    _policy(pg_engine)
    created = _request(setup, client, case, 100)
    with Session(pg_engine) as session:
        request = session.get_one(
            OrganizationSavingsWalletMovement, UUID(str(created["request_id"]))
        )
        hold_id = request.hold_id
    assert hold_id is not None
    with (
        pytest.raises(DBAPIError, match="original exact request and state"),
        Session(pg_engine) as session,
        session.begin(),
    ):
        assert release_hold(session, hold_id=hold_id)
    with (
        pytest.raises(DBAPIError, match="exact held projection"),
        Session(pg_engine) as session,
        session.begin(),
    ):
        session.get_one(FinanceWalletBalance, wallet_id).held_minor = 0
    with (
        pytest.raises(DBAPIError, match="hold evidence is immutable"),
        Session(pg_engine) as session,
        session.begin(),
    ):
        session.get_one(FinanceHold, hold_id).amount_minor = 1


def test_savings_idempotent_replay_requires_recent_mfa_after_wait(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    case, wallet_id, client, _ = _fund_group_wallet(setup, pg_engine, monkeypatch, kind="group")
    _policy(pg_engine)
    headers = _headers(case.proposer[0])
    body = {"amount_minor": 100, "wallet_pin": "123456"}
    original = setup.client.post(client, headers=headers, json=body)
    assert original.status_code == 201, original.text
    with Session(pg_engine) as session, session.begin():
        bearer = case.proposer[0]["Authorization"].partition(" ")[2]
        actor = resolve_token(session, bearer, expected_audience=Audience.CLIENT)
        assert actor is not None
        proof = session.get_one(MfaSessionProof, actor.session_id)
        now: datetime = session.execute(select(func.clock_timestamp())).scalar_one()
        deadline = now + timedelta(seconds=3)
        proof.verified_at = deadline - timedelta(seconds=300)
    actual = movements.execute_once
    reached_replay = Event()

    def delayed(
        session: Session,
        *,
        principal_id: UUID,
        operation: str,
        key: str,
        payload: dict[str, JsonValue],
        command: Callable[[Session], StoredResult],
    ) -> StoredResult:
        result = actual(
            session,
            principal_id=principal_id,
            operation=operation,
            key=key,
            payload=payload,
            command=command,
        )
        reached_replay.set()
        current: datetime = session.execute(select(func.clock_timestamp())).scalar_one()
        sleep(max((deadline - current).total_seconds(), 0) + 0.02)
        return result

    monkeypatch.setattr(movements, "execute_once", delayed)
    expired = setup.client.post(client, headers=headers, json=body)
    assert reached_replay.is_set()
    assert expired.status_code == 403, expired.text
    assert expired.json()["error"]["code"] == "mfa_recent_proof_required"
    with Session(pg_engine) as session:
        assert (
            session.scalar(select(func.count()).select_from(OrganizationSavingsWalletMovement)) == 1
        )
        assert session.get_one(FinanceWalletBalance, wallet_id).held_minor == 100
