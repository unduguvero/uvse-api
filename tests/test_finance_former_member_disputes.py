"""Private prior dispute receipts for an exited member's original wallet."""

from dataclasses import replace
from uuid import UUID, uuid4

import pyotp
import pytest
from sqlalchemy import Engine, func, select
from sqlalchemy.orm import Session
from test_finance_former_member_receipts import (
    _EMAIL,
    _LOGIN,
    _PASSWORD,
    _completion_fixture,
    _credentials,
    _reviewed_exit,
)
from test_finance_lending_api import _add_recent_totp_proof
from test_finance_member_exit import ExitActors
from test_finance_member_exit import actors as actors
from test_finance_transfer_dispute_review import _open, _post_transfer, _send_transfer
from test_finance_welfare_uses import _admin
from test_signup_http import Setup
from test_signup_http import setup as setup

from uvse_api.api.journeys import application, finance_former_member_receipts, finance_requests
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.domains.finance.ledger.models import FinanceJournalBatch
from uvse_api.domains.finance.ledger.service import JournalLine, ensure_account, post_journal
from uvse_api.domains.finance.requests.dispute_models import (
    FinanceTransferDispute,
    FinanceTransferDisputeConsent,
    FinanceTransferDisputeReview,
)
from uvse_api.domains.finance.requests.dispute_settlement_models import (
    FinanceTransferDisputeSettlement,
)
from uvse_api.domains.finance.requests.transfer_posting_models import FinanceMemberTransferPosting
from uvse_api.domains.finance.wallets.models import FinanceWallet, FinanceWalletBalance
from uvse_api.infrastructure.outbox.models import OutboxEvent

_PATH = "/api/v1/client/former-member/transfer-disputes"


def _former_login(setup: Setup, engine: Engine, *, email: str, secret: str) -> dict[str, str]:
    started = setup.client.post(
        _LOGIN, json={"email": email, "password": _PASSWORD, "audience": "client"}
    )
    assert started.status_code == 200, started.text
    with Session(engine) as session:
        now = session.scalar(select(func.clock_timestamp()))
        assert now is not None
    current = setup.client.post(
        f"{_LOGIN}/totp",
        json={
            "audience": "client",
            "challenge_token": started.json()["challenge_token"],
            "code": pyotp.TOTP(secret).at(now),
        },
    )
    assert current.status_code == 200, current.text
    return {"Authorization": f"Bearer {current.json()['access_token']}"}


def _retire_fixture_funds(session: Session, wallet_id: UUID) -> None:
    wallet = session.get_one(FinanceWallet, wallet_id)
    balance = session.get_one(FinanceWalletBalance, wallet_id)
    cash = ensure_account(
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
            JournalLine(wallet.ledger_account_id, "debit", balance.posted_minor),
            JournalLine(cash, "credit", balance.posted_minor),
        ),
    )


def _snapshot(engine: Engine) -> tuple[int, ...]:
    with Session(engine) as session:
        return tuple(
            session.execute(select(func.count()).select_from(model)).scalar_one()
            for model in (
                FinanceJournalBatch,
                FinanceTransferDispute,
                FinanceTransferDisputeReview,
                FinanceTransferDisputeConsent,
                FinanceTransferDisputeSettlement,
                OutboxEvent,
            )
        )


@pytest.mark.postgres
@pytest.mark.parametrize("cross_branch", [False, True])
def test_former_member_can_read_only_own_dispute_filed_before_exit(
    setup: Setup,
    pg_engine: Engine,
    actors: ExitActors,
    monkeypatch: pytest.MonkeyPatch,
    cross_branch: bool,
) -> None:
    monkeypatch.setattr(finance_requests, "get_settings", application.get_settings)
    transfer = _post_transfer(setup, pg_engine, cross_branch=cross_branch)
    late_transfer = _send_transfer(
        setup, transfer.sender, transfer.source_wallet, transfer.destination_wallet
    )
    dispute_id = _open(setup, transfer)
    legacy_url = f"/api/v1/client/finance/transfer-disputes/{dispute_id}/review"
    original = setup.client.get(legacy_url, headers=transfer.sender)
    assert original.status_code == 200, original.text
    review_scope = original.json()
    reviewer, _ = (
        _admin(pg_engine, "foundation_admin", setup.foundation_id, "foundation")
        if cross_branch
        else (actors.reviewer, None)
    )
    _add_recent_totp_proof(pg_engine, reviewer)
    review = setup.client.post(
        f"/api/v1/admin/finance/transfer-disputes/{dispute_id}/review",
        headers=reviewer,
        json={
            "decision": "declined",
            "amount_minor": "150",
            "provenance_sha256": review_scope["provenance_sha256"],
        },
    )
    assert review.status_code == 200, review.text
    assert review.json()["state"] == "review_declined"

    with Session(pg_engine) as session, session.begin():
        proof = session.scalars(
            select(FinanceMemberTransferPosting).where(
                FinanceMemberTransferPosting.transfer_id == transfer.id
            )
        ).one()
        sender = replace(
            actors,
            member=transfer.sender,
            member_id=proof.sender_id,
            membership_id=proof.sender_membership_id,
        )
        _retire_fixture_funds(session, transfer.source_wallet)
    case_id = _reviewed_exit(setup, pg_engine, sender)
    outsider_case_id = _reviewed_exit(setup, pg_engine, actors)
    sender_email = "former-member-dispute-sender@example.test"
    secret = _credentials(setup, pg_engine, sender.member_id, email=sender_email)
    outsider_secret = _credentials(setup, pg_engine, actors.member_id)
    archive = f"{_PATH}/{dispute_id}"
    assert setup.client.get(archive, headers=transfer.sender).status_code == 404
    monkeypatch.setattr(finance_former_member_receipts, "is_local_sandbox", lambda _: True)
    assert setup.client.get(archive, headers=transfer.sender).status_code == 401

    with Session(pg_engine) as session, session.begin():
        session.add(_completion_fixture(session, sender, case_id, transfer.source_wallet))
        session.add(_completion_fixture(session, actors, outsider_case_id, None))
    headers = _former_login(setup, pg_engine, email=sender_email, secret=secret)
    outsider = _former_login(setup, pg_engine, email=_EMAIL, secret=outsider_secret)
    late_dispute = uuid4()
    with Session(pg_engine) as session, session.begin():
        late_proof = session.scalars(
            select(FinanceMemberTransferPosting).where(
                FinanceMemberTransferPosting.transfer_id == late_transfer
            )
        ).one()
        late_audit = append_audit(
            session,
            actor_type="user",
            actor_id=sender.member_id,
            action="finance.transfer.dispute_opened",
            resource_type="finance_transfer_dispute",
            resource_id=late_dispute,
            request_id=uuid4(),
            outcome="success",
            details={"purpose": "incorrect_amount"},
        )
        session.add(
            FinanceTransferDispute(
                id=late_dispute,
                transfer_id=late_transfer,
                original_batch_id=late_proof.original_batch_id,
                destination_wallet_id=late_proof.destination_wallet_id,
                opened_by=sender.member_id,
                amount_minor=late_proof.amount_minor,
                reason="incorrect_amount",
                opened_at=session.execute(select(func.clock_timestamp())).scalar_one(),
                opened_audit_id=late_audit.id,
            )
        )

    before = _snapshot(pg_engine)
    received = setup.client.get(archive, headers=headers)
    assert received.status_code == 200, received.text
    assert received.headers["Cache-Control"] == "no-store"
    assert received.json() == {
        "dispute_id": str(dispute_id),
        "amount_minor": "150",
        "currency": "KES",
        "opened_at": original.json()["opened_at"],
        "state": "closed",
    }
    for denied in (
        setup.client.get(archive, headers=outsider),
        setup.client.get(f"{_PATH}/{late_dispute}", headers=headers),
        setup.client.get(f"{_PATH}/{uuid4()}", headers=headers),
    ):
        assert denied.status_code == 404, denied.text
        assert denied.json()["error"]["code"] == "former_member_unavailable"
    assert setup.client.get(legacy_url, headers=headers).status_code == 401
    assert setup.client.post(archive, headers=headers).status_code == 405

    with Session(pg_engine) as session, session.begin():
        audits = session.scalars(
            select(AuditRecord).where(
                AuditRecord.action == "finance.member_exit.transfer_dispute_read"
            )
        ).all()
        assert len(audits) == 1
        assert (audits[0].actor_id, audits[0].resource_id, audits[0].scope_id) == (
            sender.member_id,
            dispute_id,
            None,
        )
        assert audits[0].details == {"state": "closed"}
        wallet = session.get_one(FinanceWallet, transfer.source_wallet)
        wallet.ledger_account_id = ensure_account(
            session,
            code="finance:test:former-dispute:unrelated-ledger",
            name="Unrelated test wallet ledger",
            account_type="liability",
            normal_side="credit",
        )
    wrong_ledger = setup.client.get(archive, headers=headers)
    assert wrong_ledger.status_code == 404, wrong_ledger.text
    assert wrong_ledger.json()["error"]["code"] == "former_member_unavailable"
    assert _snapshot(pg_engine) == before
    assert (
        setup.client.post("/api/v1/auth/former-member/logout", headers=headers).status_code == 204
    )
    assert setup.client.get(archive, headers=headers).status_code == 401
