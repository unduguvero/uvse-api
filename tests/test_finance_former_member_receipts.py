"""Former-member receipt authority is conditional on proven voluntary closure."""

from uuid import UUID, uuid4

import pyotp
import pytest
from sqlalchemy import Engine, func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from test_finance_lending_api import _add_recent_totp_proof
from test_finance_member_exit import ExitActors, _key, _request_body
from test_finance_member_exit import actors as actors
from test_signup_http import (
    Setup,
    _fund_synthetic_personal_wallet,
    _seed_contribution_client_member,
)
from test_signup_http import setup as setup

from uvse_api.api.journeys import finance_former_member_receipts
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.domains.finance.ledger.models import FinanceAccount, FinanceJournalEntry
from uvse_api.domains.finance.ledger.service import JournalLine, ensure_account, post_journal
from uvse_api.domains.finance.member_exit.models import (
    MEMBER_EXIT_RESOURCE,
    MemberExitCompletion,
    MemberExitReview,
)
from uvse_api.domains.finance.wallets.models import FinanceWallet
from uvse_api.domains.iam.authentication.models import LoginChallenge
from uvse_api.domains.iam.credentials.models import PasswordCredential
from uvse_api.domains.iam.credentials.passwords import hash_password
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.mfa.models import MfaFactor
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.iam.sessions.refresh_models import RefreshFamily
from uvse_api.domains.organizations.models import Membership

_LOGIN = "/api/v1/auth/former-member/login"
_RECEIPTS = "/api/v1/client/former-member/receipts"
_PASSWORD = "synthetic former member password for tests"
_EMAIL = "voluntary-exit-owner@example.com"


def _credentials(setup: Setup, engine: Engine, member_id: UUID, *, email: str = _EMAIL) -> str:
    secret = pyotp.random_base32()
    with Session(engine) as session, session.begin():
        factor = session.scalar(select(MfaFactor).where(MfaFactor.user_id == member_id))
        assert factor is not None
        factor.sealed_secret = setup.crypto.seal(secret, f"mfa-seed:{factor.id}")
        session.get_one(Identity, member_id).email = email
        session.add(PasswordCredential(user_id=member_id, password_hash=hash_password(_PASSWORD)))
    return secret


def _historical_wallet_history(engine: Engine, member_id: UUID) -> UUID:
    with Session(engine) as session, session.begin():
        wallet_id = _fund_synthetic_personal_wallet(
            session, identity_id=member_id, amount_minor=4_200
        )
        wallet = session.get_one(FinanceWallet, wallet_id)
        cash_id = ensure_account(
            session,
            code="finance:test:contribution-closeout:cash",
            name="Contribution closeout test cash",
            account_type="asset",
            normal_side="debit",
        )
        audit = append_audit(
            session,
            actor_type="system",
            action="finance.test.wallet_settled",
            resource_type="finance_wallet",
            resource_id=wallet_id,
            request_id=uuid4(),
            outcome="success",
        )
        post_journal(
            session,
            source_type="finance.test.wallet_settled",
            source_id=uuid4(),
            audit_record_id=audit.id,
            lines=(
                JournalLine(wallet.ledger_account_id, "debit", 4_200),
                JournalLine(cash_id, "credit", 4_200),
            ),
        )
    return wallet_id


def _reviewed_exit(
    setup: Setup,
    engine: Engine,
    people: ExitActors,
    *,
    member_has_recent_proof: bool = False,
    reviewer_has_recent_proof: bool = False,
) -> UUID:
    if not member_has_recent_proof:
        _add_recent_totp_proof(engine, people.member)
    if not reviewer_has_recent_proof:
        _add_recent_totp_proof(engine, people.reviewer)
    with Session(engine) as session:
        membership_version = session.get_one(Membership, people.membership_id).version
    result = setup.client.post(
        "/api/v1/client/finance/exit-requests",
        headers=_key(people.member),
        json=_request_body() | {"expected_membership_version": membership_version},
    )
    assert result.status_code == 201, result.text
    case_id = UUID(result.json()["case_id"])
    path = f"{people.admin_url}/{case_id}"
    snapshot = setup.client.get(path, headers=people.reviewer)
    assert snapshot.json()["current_status"] == "no_known_blockers", snapshot.text
    reviewed = setup.client.post(
        f"{path}/reviews",
        headers=_key(people.reviewer),
        json={
            "expected_review_number": 1,
            "expected_checklist_sha256": snapshot.json()["checklist_sha256"],
        },
    )
    assert reviewed.status_code == 200, reviewed.text
    assert reviewed.json()["outcome"] == "reviewed_clear", reviewed.text
    return case_id


def _completion_fixture(
    session: Session, people: ExitActors, case_id: UUID, wallet_id: UUID | None
) -> MemberExitCompletion:
    """Insert synthetic finalization evidence for a route that has no closure writer."""
    identity = session.get_one(Identity, people.member_id)
    membership = session.get_one(Membership, people.membership_id)
    revoked_at = session.scalar(select(func.clock_timestamp()))
    assert revoked_at is not None
    identity.status = "closed"
    identity.security_version += 1
    membership.state = "revoked"
    membership.revoked_at = revoked_at
    membership.version += 1
    session.flush()
    review = session.get_one(MemberExitReview, (case_id, 1))
    audit = append_audit(
        session,
        actor_type="user",
        actor_id=identity.id,
        action="finance.member_exit.completed",
        resource_type=MEMBER_EXIT_RESOURCE,
        resource_id=case_id,
        request_id=uuid4(),
        outcome="success",
        details={"terms_sha256": f"sha256:{review.checklist_sha256}"},
    )
    completed_at = session.scalar(select(func.clock_timestamp()))
    assert completed_at is not None
    return MemberExitCompletion(
        case_id=case_id,
        review_number=1,
        member_id=identity.id,
        wallet_id=wallet_id,
        audit_id=audit.id,
        completed_at=completed_at,
    )


@pytest.mark.postgres
def test_former_member_can_read_only_original_wallet_receipts(
    setup: Setup, pg_engine: Engine, actors: ExitActors, monkeypatch: pytest.MonkeyPatch
) -> None:
    wallet_id = _historical_wallet_history(pg_engine, actors.member_id)
    case_id = _reviewed_exit(setup, pg_engine, actors)
    seed = _credentials(setup, pg_engine, actors.member_id)
    _, outsider_id, _ = _seed_contribution_client_member(
        setup, pg_engine, email="former-member-receipt-outsider@example.test"
    )
    with Session(pg_engine) as session, session.begin():
        outsider_wallet_id = _fund_synthetic_personal_wallet(
            session, identity_id=outsider_id, amount_minor=3_501
        )
        outsider_wallet = session.get_one(FinanceWallet, outsider_wallet_id)
        outsider_entry = session.scalar(
            select(FinanceJournalEntry.id).where(
                FinanceJournalEntry.account_id == outsider_wallet.ledger_account_id
            )
        )
        assert outsider_entry is not None

    login = {"email": _EMAIL, "password": _PASSWORD, "audience": "client"}
    assert setup.client.post(_LOGIN, json=login).status_code == 404
    monkeypatch.setattr(finance_former_member_receipts, "is_local_sandbox", lambda _: True)
    assert setup.client.post(_LOGIN, json=login).status_code == 403
    assert setup.client.get(_RECEIPTS, headers=actors.member).status_code == 401

    with Session(pg_engine) as session:
        review = session.get_one(MemberExitReview, (case_id, 1))
    completed = setup.client.post(
        f"/api/v1/client/finance/exit-requests/{case_id}/complete",
        headers=_key(actors.member),
        json={
            "expected_review_number": review.number,
            "expected_checklist_sha256": review.checklist_sha256,
            "confirm_permanent_exit": True,
        },
    )
    assert completed.status_code == 200, completed.text
    with Session(pg_engine) as session:
        assert session.get_one(MemberExitCompletion, case_id).wallet_id == wallet_id
    assert setup.client.post("/api/v1/auth/login", json=login).status_code == 403
    assert setup.client.post(_LOGIN, json={**login, "audience": "admin"}).status_code == 403

    challenge = setup.client.post(_LOGIN, json=login)
    assert challenge.status_code == 200, challenge.text
    assert challenge.headers["Cache-Control"] == "no-store"
    with Session(pg_engine) as session:
        now = session.scalar(select(func.clock_timestamp()))
        assert now is not None
    body = {
        "audience": "client",
        "challenge_token": challenge.json()["challenge_token"],
        "code": pyotp.TOTP(seed).at(now),
    }
    assert setup.client.post("/api/v1/auth/login/totp", json=body).status_code == 403
    logged_in = setup.client.post(f"{_LOGIN}/totp", json=body)
    assert logged_in.status_code == 200, logged_in.text
    assert logged_in.headers["Cache-Control"] == "no-store"
    token = logged_in.json()
    assert set(token) == {"session_id", "purpose", "access_token", "expires_at"}
    assert token["purpose"] == "former_member"
    assert setup.client.post(f"{_LOGIN}/totp", json=body).status_code == 403

    headers = {"Authorization": f"Bearer {token['access_token']}"}
    assert setup.client.get("/api/v1/client/finance", headers=headers).status_code == 401
    assert (
        setup.client.get(
            "/api/v1/auth/session", headers=headers, params={"audience": "client"}
        ).status_code
        == 401
    )
    assert (
        setup.client.get(
            _RECEIPTS, headers=headers, params={"cursor": str(outsider_entry)}
        ).status_code
        == 422
    )

    first = setup.client.get(_RECEIPTS, headers=headers, params={"limit": 1})
    assert first.status_code == 200, first.text
    assert first.headers["Cache-Control"] == "no-store"
    assert first.json()["items"][0]["entry_id"] == first.json()["next_cursor"]
    second = setup.client.get(
        _RECEIPTS, headers=headers, params={"limit": 1, "cursor": first.json()["next_cursor"]}
    )
    assert second.status_code == 200, second.text
    assert second.json()["next_cursor"] is None
    items = first.json()["items"] + second.json()["items"]
    assert {(item["direction"], item["amount_minor"]) for item in items} == {
        ("debit", "4200"),
        ("credit", "4200"),
    }
    assert str(outsider_entry) not in first.text + second.text

    with (
        pytest.raises(IntegrityError, match="Retained wallet custody is immutable"),
        Session(pg_engine) as session,
        session.begin(),
    ):
        wallet = session.get_one(FinanceWallet, wallet_id)
        wallet.ledger_account_id = ensure_account(
            session,
            code="finance:test:former-member:unrelated",
            name="Unrelated ledger test account",
            account_type="liability",
            normal_side="credit",
        )
    assert setup.client.get(_RECEIPTS, headers=headers).status_code == 200
    with Session(pg_engine) as session, session.begin():
        wallet = session.get_one(FinanceWallet, wallet_id)
        session.get_one(FinanceAccount, wallet.ledger_account_id).normal_side = "debit"
    assert setup.client.get(_RECEIPTS, headers=headers).status_code == 404

    session_id = UUID(token["session_id"])
    with Session(pg_engine) as session:
        persisted = session.get_one(IdentitySession, session_id)
        assert persisted.user_id == actors.member_id
        assert (
            persisted.membership_id
            is persisted.assignment_id
            is persisted.platform_grant_id
            is None
        )
        assert (
            session.scalar(select(RefreshFamily).where(RefreshFamily.session_id == session_id))
            is None
        )
    assert (
        setup.client.post("/api/v1/auth/former-member/logout", headers=headers).status_code == 204
    )
    assert setup.client.get(_RECEIPTS, headers=headers).status_code == 401


@pytest.mark.postgres
def test_missing_or_wrong_original_wallet_evidence_cannot_open_former_login(
    setup: Setup, pg_engine: Engine, actors: ExitActors, monkeypatch: pytest.MonkeyPatch
) -> None:
    case_id = _reviewed_exit(setup, pg_engine, actors)
    _credentials(setup, pg_engine, actors.member_id)
    _, outsider_id, _ = _seed_contribution_client_member(
        setup, pg_engine, email="former-member-provenance-outsider@example.test"
    )
    with Session(pg_engine) as session, session.begin():
        outsider_wallet_id = _fund_synthetic_personal_wallet(
            session, identity_id=outsider_id, amount_minor=1_100
        )
    with pytest.raises(IntegrityError, match="original custody evidence"):
        with Session(pg_engine) as session, session.begin():
            session.add(_completion_fixture(session, actors, case_id, outsider_wallet_id))
    with Session(pg_engine) as session, session.begin():
        identity = session.get_one(Identity, actors.member_id)
        identity.status = "closed"
        identity.security_version += 1

    monkeypatch.setattr(finance_former_member_receipts, "is_local_sandbox", lambda _: True)
    response = setup.client.post(
        _LOGIN, json={"email": _EMAIL, "password": _PASSWORD, "audience": "client"}
    )
    assert response.status_code == 403, response.text
    with Session(pg_engine) as session:
        assert (
            session.scalar(select(LoginChallenge).where(LoginChallenge.purpose == "former_member"))
            is None
        )


@pytest.mark.postgres
def test_no_wallet_receipt_read_is_audited(
    setup: Setup, pg_engine: Engine, actors: ExitActors, monkeypatch: pytest.MonkeyPatch
) -> None:
    case_id = _reviewed_exit(setup, pg_engine, actors)
    seed = _credentials(setup, pg_engine, actors.member_id)
    with Session(pg_engine) as session, session.begin():
        session.add(_completion_fixture(session, actors, case_id, None))
    monkeypatch.setattr(finance_former_member_receipts, "is_local_sandbox", lambda _: True)

    challenge = setup.client.post(
        _LOGIN, json={"email": _EMAIL, "password": _PASSWORD, "audience": "client"}
    )
    assert challenge.status_code == 200, challenge.text
    with Session(pg_engine) as session:
        now = session.scalar(select(func.clock_timestamp()))
        assert now is not None
    logged_in = setup.client.post(
        f"{_LOGIN}/totp",
        json={
            "audience": "client",
            "challenge_token": challenge.json()["challenge_token"],
            "code": pyotp.TOTP(seed).at(now),
        },
    )
    assert logged_in.status_code == 200, logged_in.text
    response = setup.client.get(
        _RECEIPTS, headers={"Authorization": f"Bearer {logged_in.json()['access_token']}"}
    )
    assert response.status_code == 200, response.text
    assert response.json() == {"items": [], "next_cursor": None}
    with Session(pg_engine) as session:
        audit = session.scalars(
            select(AuditRecord).where(
                AuditRecord.action == "finance.member_exit.receipts_read",
                AuditRecord.resource_id == case_id,
            )
        ).one()
        assert audit.actor_id == actors.member_id
        assert audit.details == {"count": 0}
        assert (
            session.scalar(
                select(FinanceWallet.id).where(FinanceWallet.identity_id == actors.member_id)
            )
            is None
        )
