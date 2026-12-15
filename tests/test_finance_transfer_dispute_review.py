"""Original private scopes and voluntary exact assent for transfer disputes."""

from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import timedelta
from hmac import digest
from secrets import token_urlsafe
from uuid import UUID, uuid4

import pytest
from sqlalchemy import Engine, func, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session
from test_finance_lending_api import _add_recent_totp_proof
from test_finance_welfare_contributions import prepare_welfare_payer
from test_finance_welfare_uses import _admin
from test_signup_http import Setup, _seed_contribution_client_member
from test_signup_http import setup as setup

from uvse_api.api.journeys import application, finance_requests
from uvse_api.domains.finance.ledger.models import FinanceJournalBatch
from uvse_api.domains.finance.requests.dispute_models import (
    FinanceTransferDisputeConsent,
    FinanceTransferDisputeReview,
    FinanceTransferDisputeRevocation,
)
from uvse_api.domains.finance.wallets.models import FinanceWallet, FinanceWalletBalance
from uvse_api.domains.finance.wallets.service import ensure_personal_wallet
from uvse_api.domains.iam.credentials.passwords import hash_password
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.persons.models import IdentityPersonBinding, VerifiedPerson
from uvse_api.domains.iam.profiles.models import Profile
from uvse_api.domains.iam.wallet_pin.models import WalletPin
from uvse_api.domains.organizations.models import AdminAssignment, Membership, Organization


@dataclass(frozen=True)
class Transfer:
    id: UUID
    sender: dict[str, str]
    recipient: dict[str, str]
    recipient_id: UUID
    membership_id: UUID
    source_wallet: UUID
    destination_wallet: UUID
    recipient_branch: UUID


def _branch(session: Session, foundation_id: UUID) -> Organization:
    branch = Organization(
        name=f"Test branch {uuid4()}",
        kind="branch",
        parent_kind="foundation",
        parent_id=foundation_id,
    )
    session.add(branch)
    session.flush()
    return branch


def _post_transfer(setup: Setup, engine: Engine, *, cross_branch: bool) -> Transfer:
    recipient_setup = setup
    if cross_branch:
        with Session(engine) as session, session.begin():
            branch = _branch(session, setup.foundation_id)
            cbo = Organization(
                name="Test destination CBO", kind="cbo", parent_kind="branch", parent_id=branch.id
            )
            session.add(cbo)
            session.flush()
            recipient_setup = replace(setup, branch_id=branch.id, cbo_id=cbo.id)
    sender, source = prepare_welfare_payer(setup, engine, amount_minor=500)
    recipient, recipient_id, membership_id = _seed_contribution_client_member(
        recipient_setup, engine, email="dispute-review-recipient@example.com"
    )
    with Session(engine) as session, session.begin():
        sender_id = session.get_one(FinanceWallet, source).identity_id
        assert sender_id is not None
        session.get_one(Identity, sender_id).email = "dispute-review-sender@example.com"
        destination = ensure_personal_wallet(session, identity_id=recipient_id).id
        session.add(
            Profile(
                user_id=recipient_id,
                first_name="Synthetic",
                last_name="Member",
                phone="+254711111112",
                revision=1,
            )
        )
        pin = digest(
            b"p" * 64,
            b"uvse.wallet-pin.v1\0" + recipient_id.bytes + b"\0" + b"123456",
            "sha256",
        ).hex()
        session.add(
            WalletPin(
                user_id=recipient_id,
                password_hash=hash_password(pin),
                pepper_version="v1",
                revision=1,
                failed_attempts=0,
            )
        )
    quote = setup.client.post(
        "/api/v1/client/finance/quotes",
        headers={**sender, "Idempotency-Key": token_urlsafe(24)},
        json={
            "operation": "internal_transfer",
            "source_wallet_id": str(source),
            "destination_wallet_id": str(destination),
            "amount_minor": "150",
        },
    )
    assert quote.status_code == 201, quote.text
    sent = setup.client.post(
        "/api/v1/client/finance/requests",
        headers={**sender, "Idempotency-Key": token_urlsafe(24)},
        json={"quote_id": quote.json()["quote_id"], "wallet_pin": "123456"},
    )
    assert sent.status_code == 201 and sent.json()["state"] == "posted", sent.text
    return Transfer(
        UUID(sent.json()["request_id"]),
        sender,
        recipient,
        recipient_id,
        membership_id,
        source,
        destination,
        recipient_setup.branch_id,
    )


def _open(setup: Setup, transfer: Transfer) -> UUID:
    opened = setup.client.post(
        f"/api/v1/client/finance/requests/{transfer.id}/disputes",
        headers=transfer.sender,
        json={
            "destination_wallet_id": str(transfer.destination_wallet),
            "reason": "incorrect_recipient",
        },
    )
    assert opened.status_code == 201, opened.text
    return UUID(opened.json()["dispute_id"])


def _is_authorized(session: Session, dispute: UUID) -> bool:
    return bool(
        session.scalar(
            text("SELECT EXISTS (SELECT 1 FROM uvse_finance_transfer_dispute_authorized(:id))"),
            {"id": dispute},
        )
    )


@pytest.mark.postgres
@pytest.mark.parametrize("cross_branch", [False, True])
def test_exact_dispute_scope_and_revocable_original_recipient_consent(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch, cross_branch: bool
) -> None:
    monkeypatch.setattr(finance_requests, "get_settings", application.get_settings)
    transfer = _post_transfer(setup, pg_engine, cross_branch=cross_branch)
    dispute = _open(setup, transfer)
    participant = f"/api/v1/client/finance/transfer-disputes/{dispute}"
    admin = f"/api/v1/admin/finance/transfer-disputes/{dispute}/review"
    branch_reviewer, branch_assignment = _admin(
        pg_engine, "branch_admin", setup.branch_id, "branch"
    )
    foundation_reviewer, foundation_assignment = _admin(
        pg_engine, "foundation_admin", setup.foundation_id, "foundation"
    )
    reviewer = foundation_reviewer if cross_branch else branch_reviewer
    wrong_reviewer = branch_reviewer if cross_branch else foundation_reviewer
    exact_assignment = foundation_assignment if cross_branch else branch_assignment
    scope_kind = "foundation" if cross_branch else "branch"
    scope_id = setup.foundation_id if cross_branch else setup.branch_id
    outsider, _, _ = _seed_contribution_client_member(
        setup, pg_engine, email="dispute-review-outsider@example.test"
    )
    assert setup.client.get(f"{participant}/review", headers=outsider).status_code == 404
    assert setup.client.get(f"{participant}/review", headers=reviewer).status_code == 401
    assert setup.client.get(admin, headers=transfer.recipient).status_code == 401
    receipt = setup.client.get(f"{participant}/review", headers=transfer.recipient)
    assert receipt.status_code == 200, receipt.text
    assert receipt.headers["cache-control"] == "no-store"
    assert receipt.json()["state"] == "pending_review"
    assert receipt.json()["review_scope_id"] == str(scope_id)
    assert receipt.json()["review_scope_kind"] == scope_kind
    assert setup.client.get(admin, headers=wrong_reviewer).status_code == 404
    assert setup.client.get(admin, headers=setup.admin_headers).status_code == 404

    linked, linked_assignment = _admin(pg_engine, f"{scope_kind}_admin", scope_id, scope_kind)
    with Session(pg_engine) as session, session.begin():
        person = VerifiedPerson(verification_method="manual_photo_id")
        session.add(person)
        session.flush()
        actor = session.get_one(AdminAssignment, linked_assignment).user_id
        session.add_all(
            [
                IdentityPersonBinding(identity_id=actor, person_id=person.id),
                IdentityPersonBinding(identity_id=transfer.recipient_id, person_id=person.id),
            ]
        )
    review_body = {
        "decision": "approved",
        "amount_minor": "150",
        "provenance_sha256": receipt.json()["provenance_sha256"],
    }
    assert setup.client.post(admin, headers=linked, json=review_body).status_code == 404
    assert setup.client.post(admin, headers=wrong_reviewer, json=review_body).status_code == 404
    assert (
        setup.client.post(
            admin, headers=reviewer, json={**review_body, "amount_minor": "151"}
        ).status_code
        == 409
    )
    reviewed = setup.client.post(admin, headers=reviewer, json=review_body)
    assert reviewed.status_code == 200, reviewed.text
    offered = reviewed.json()
    assert offered["state"] == "awaiting_recipient"
    assert setup.client.post(admin, headers=reviewer, json=review_body).json() == offered
    assert (
        setup.client.post(
            admin, headers=reviewer, json={**review_body, "decision": "declined"}
        ).status_code
        == 409
    )

    exact = {
        "wallet_pin": "123456",
        "amount_minor": "150",
        "terms_sha256": offered["terms_sha256"],
        "expires_at": offered["expires_at"],
    }
    assent_path = f"{participant}/recipient-consent"
    assent = {**exact, "decision": "authorized"}
    assert setup.client.post(assent_path, headers=transfer.sender, json=assent).status_code == 404
    assert (
        setup.client.post(assent_path, headers=transfer.recipient, json=assent).status_code == 403
    )
    _add_recent_totp_proof(pg_engine, transfer.recipient)
    assert (
        setup.client.post(
            assent_path, headers=transfer.recipient, json={**assent, "terms_sha256": "0" * 64}
        ).status_code
        == 409
    )
    denied = setup.client.post(
        assent_path, headers=transfer.recipient, json={**assent, "wallet_pin": "000000"}
    )
    assert denied.status_code == 422 and "000000" not in denied.text
    decided = setup.client.post(assent_path, headers=transfer.recipient, json=assent)
    assert decided.status_code == 200, decided.text
    assert decided.json()["state"] == "authorized"
    assert (
        setup.client.post(assent_path, headers=transfer.recipient, json=assent).json()
        == decided.json()
    )
    with Session(pg_engine) as session:
        proof = session.execute(
            text("SELECT * FROM uvse_finance_transfer_dispute_authorized(:id)"), {"id": dispute}
        ).one()
        assert proof.recipient_membership_id == transfer.membership_id
        assert proof.reviewer_assignment_id == exact_assignment
        assert proof.recipient_id == transfer.recipient_id
        assert proof.source_wallet_id == transfer.source_wallet
        assert proof.destination_wallet_id == transfer.destination_wallet
        assert proof.scope_id == scope_id and proof.amount_minor == 150
        assert (
            session.get_one(FinanceTransferDisputeReview, dispute).audit_id == proof.review_audit_id
        )
        assert (
            session.get_one(FinanceTransferDisputeConsent, dispute).audit_id
            == proof.consent_audit_id
        )

    with pytest.raises(DBAPIError, match="Transfer dispute consent is immutable"):
        with pg_engine.begin() as connection:
            connection.execute(
                text("""
                UPDATE uvse_finance_transfer_dispute_consent SET amount_minor = 151 WHERE dispute_id = :id
            """),
                {"id": dispute},
            )

    assert (
        setup.client.post(f"{assent_path}/revoke", headers=transfer.sender, json=exact).status_code
        == 404
    )
    revoked = setup.client.post(f"{assent_path}/revoke", headers=transfer.recipient, json=exact)
    assert revoked.status_code == 200 and revoked.json()["state"] == "revoked", revoked.text
    assert (
        setup.client.post(f"{assent_path}/revoke", headers=transfer.recipient, json=exact).json()
        == revoked.json()
    )
    assert (
        setup.client.post(assent_path, headers=transfer.recipient, json=assent).json()
        == revoked.json()
    )
    with Session(pg_engine) as session:
        assert not _is_authorized(session, dispute)
        assert session.get(FinanceTransferDisputeRevocation, dispute) is not None
        assert session.get_one(FinanceWalletBalance, transfer.source_wallet).posted_minor == 350
        assert (
            session.get_one(FinanceWalletBalance, transfer.destination_wallet).posted_minor == 150
        )
        assert (
            session.scalar(
                select(func.count())
                .select_from(FinanceJournalBatch)
                .where(FinanceJournalBatch.source_type == "finance.transfer")
            )
            == 1
        )


@pytest.mark.postgres
@pytest.mark.parametrize("ambiguous_at_intake", [True, False])
def test_dispute_scope_anchor_denies_ambiguous_or_changed_original_branch(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch, ambiguous_at_intake: bool
) -> None:
    monkeypatch.setattr(finance_requests, "get_settings", application.get_settings)
    with Session(pg_engine) as session, session.begin():
        second_branch = _branch(session, setup.foundation_id)
        other_cbo = Organization(
            kind="cbo",
            name="Other synthetic CBO",
            parent_id=second_branch.id,
            parent_kind="branch",
        )
        session.add(other_cbo)
        session.flush()
        second_branch_id, other_cbo_id = second_branch.id, other_cbo.id
    transfer = _post_transfer(setup, pg_engine, cross_branch=False)
    if ambiguous_at_intake:
        with Session(pg_engine) as session, session.begin():
            membership = session.get_one(Membership, transfer.membership_id)
            session.add(
                Membership(
                    user_id=transfer.recipient_id,
                    cbo_id=other_cbo_id,
                    state="active",
                    starts_at=membership.starts_at + timedelta(milliseconds=1),
                )
            )
    dispute = _open(setup, transfer)
    if not ambiguous_at_intake:
        with Session(pg_engine) as session, session.begin():
            session.get_one(Organization, setup.cbo_id).parent_id = second_branch_id
    participant = f"/api/v1/client/finance/transfer-disputes/{dispute}/review"
    admin = f"/api/v1/admin/finance/transfer-disputes/{dispute}/review"
    branch_reviewer, _ = _admin(pg_engine, "branch_admin", setup.branch_id, "branch")
    new_branch_reviewer, _ = _admin(pg_engine, "branch_admin", second_branch_id, "branch")
    receipt = setup.client.get(participant, headers=transfer.recipient)
    assert receipt.status_code == 200 and receipt.json()["state"] == "pending_unrouted", (
        receipt.text
    )
    assert setup.client.get(admin, headers=branch_reviewer).status_code == 404
    assert setup.client.get(admin, headers=new_branch_reviewer).status_code == 404
    with Session(pg_engine) as session:
        assert not _is_authorized(session, dispute)


@pytest.mark.postgres
def test_legacy_dispute_keeps_original_receipt_and_gains_exact_scope_evidence(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    from conftest import migrate, migration_config

    from alembic import command

    monkeypatch.setattr(finance_requests, "get_settings", application.get_settings)
    transfer = _post_transfer(setup, pg_engine, cross_branch=False)
    with pg_engine.begin() as connection:
        config = migration_config()
        config.attributes["connection"] = connection
        command.downgrade(config, "0138_member_transfer_dispute")
    dispute = _open(setup, transfer)
    migrate(pg_engine)
    url = f"/api/v1/client/finance/transfer-disputes/{dispute}/review"
    review = setup.client.get(url, headers=transfer.recipient)
    assert review.status_code == 200 and review.json()["state"] == "pending_review", review.text
    assert review.json()["review_scope_id"] == str(setup.branch_id)
    assert review.json()["transfer_id"] == str(transfer.id)
    with pytest.raises(DBAPIError, match="original scope evidence require retention"):
        with pg_engine.begin() as connection:
            config = migration_config()
            config.attributes["connection"] = connection
            command.downgrade(config, "0138_member_transfer_dispute")


@pytest.mark.postgres
def test_recipient_offer_expires_and_late_admin_authority_rolls_back(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    from uvse_api.api.journeys import finance_transfer_dispute_review

    monkeypatch.setattr(finance_requests, "get_settings", application.get_settings)
    transfer = _post_transfer(setup, pg_engine, cross_branch=False)
    dispute = _open(setup, transfer)
    reviewer, assignment = _admin(pg_engine, "branch_admin", setup.branch_id, "branch")
    _add_recent_totp_proof(pg_engine, transfer.recipient)
    admin_url = f"/api/v1/admin/finance/transfer-disputes/{dispute}/review"
    read = setup.client.get(admin_url, headers=reviewer)
    assert read.status_code == 200, read.text
    body = {
        "decision": "approved",
        "amount_minor": "150",
        "provenance_sha256": read.json()["provenance_sha256"],
    }
    with pg_engine.begin() as connection:
        connection.execute(
            text("""
            UPDATE uvse_admin_assignment SET expires_at = clock_timestamp() + interval '1 second'
            WHERE id = :id
        """),
            {"id": assignment},
        )

    append = finance_transfer_dispute_review.append_audit

    def delay_audit[**P, T](operation: Callable[P, T]) -> Callable[P, T]:
        def delayed(*args: P.args, **kwargs: P.kwargs) -> T:
            # Pause after admission and before evidence is flushed.
            with pg_engine.connect() as connection:
                connection.execute(text("SELECT pg_sleep(1.2)"))
            return operation(*args, **kwargs)

        return delayed

    with monkeypatch.context() as patched:
        patched.setattr(finance_transfer_dispute_review, "append_audit", delay_audit(append))
        elapsed = setup.client.post(admin_url, headers=reviewer, json=body)
        assert elapsed.status_code == 404, elapsed.text
    with Session(pg_engine) as session:
        assert session.get(FinanceTransferDisputeReview, dispute) is None

    platform = setup.admin_headers
    _add_recent_totp_proof(pg_engine, platform)
    draft = setup.client.post(
        "/api/v1/admin/finance/policies/approval/drafts",
        headers=platform,
        json={
            "expected_version": 1,
            "approval_ttl_seconds": 2,
            "tiers": [{"minimum_amount_minor": 0, "additional_approvals": 0}],
        },
    )
    assert draft.status_code == 201, draft.text
    live = setup.client.post(
        f"/api/v1/admin/finance/policies/approval/{draft.json()['policy_id']}/publish",
        headers=platform,
        json={"expected_version": 2},
    )
    assert live.status_code == 200, live.text
    reviewer, _ = _admin(pg_engine, "branch_admin", setup.branch_id, "branch")
    reviewed = setup.client.post(admin_url, headers=reviewer, json=body)
    assert reviewed.status_code == 200, reviewed.text
    recipient_url = f"/api/v1/client/finance/transfer-disputes/{dispute}"
    grant = reviewed.json()
    with pg_engine.connect() as connection:
        connection.execute(text("SELECT pg_sleep(2.1)"))
    assert (
        setup.client.get(f"{recipient_url}/review", headers=transfer.recipient).json()["state"]
        == "expired"
    )
    denied = setup.client.post(
        f"{recipient_url}/recipient-consent",
        headers=transfer.recipient,
        json={
            "wallet_pin": "123456",
            "decision": "authorized",
            "amount_minor": "150",
            "terms_sha256": grant["terms_sha256"],
            "expires_at": grant["expires_at"],
        },
    )
    assert denied.status_code == 409, denied.text
    assert denied.json()["error"]["code"] == "finance_transfer_dispute_offer_unavailable"
    with Session(pg_engine) as session:
        assert session.get(FinanceTransferDisputeConsent, dispute) is None
        assert not _is_authorized(session, dispute)
