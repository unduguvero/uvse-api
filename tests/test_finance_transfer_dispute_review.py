"""Original private scopes and voluntary exact assent for transfer disputes."""

from collections.abc import Callable, Sequence
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from hmac import digest
from secrets import token_urlsafe
from uuid import UUID, uuid4

import pytest
from sqlalchemy import Engine, Row, Select, func, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session
from test_finance_lending_api import _add_recent_totp_proof
from test_finance_welfare_contributions import prepare_welfare_payer
from test_finance_welfare_uses import _admin
from test_signup_http import Setup, _seed_contribution_client_member, kyc_reviewer
from test_signup_http import setup as setup

from uvse_api.api.journeys import application, finance_requests, finance_transfer_dispute_review
from uvse_api.domains.finance.ledger.models import FinanceJournalBatch, FinanceJournalEntry
from uvse_api.domains.finance.requests.dispute_models import (
    FinanceTransferDisputeConsent,
    FinanceTransferDisputeReview,
    FinanceTransferDisputeRevocation,
)
from uvse_api.domains.finance.requests.transfer_posting_models import FinanceMemberTransferPosting
from uvse_api.domains.finance.wallets.models import FinanceWallet, FinanceWalletBalance
from uvse_api.domains.finance.wallets.service import ensure_personal_wallet
from uvse_api.domains.iam.credentials.passwords import hash_password
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.mfa.models import MfaSessionProof
from uvse_api.domains.iam.persons.models import IdentityPersonBinding, VerifiedPerson
from uvse_api.domains.iam.profiles.models import Profile
from uvse_api.domains.iam.sessions.models import IdentitySession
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


def _post_transfer(
    setup: Setup,
    engine: Engine,
    *,
    cross_branch: bool,
    recipient_secondary_cbo: UUID | None = None,
) -> Transfer:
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
        if recipient_secondary_cbo is not None:
            original_member = session.get_one(Membership, membership_id)
            session.add(
                Membership(
                    user_id=recipient_id,
                    cbo_id=recipient_secondary_cbo,
                    state="active",
                    starts_at=original_member.starts_at,
                )
            )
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
    return Transfer(
        _send_transfer(setup, sender, source, destination),
        sender,
        recipient,
        recipient_id,
        membership_id,
        source,
        destination,
        recipient_setup.branch_id,
    )


def _send_transfer(setup: Setup, sender: dict[str, str], source: UUID, destination: UUID) -> UUID:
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
    return UUID(sent.json()["request_id"])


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
def test_dispute_discovery_is_paged_and_scoped_to_original_parties_and_current_reviewer(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch, cross_branch: bool
) -> None:
    monkeypatch.setattr(finance_requests, "get_settings", application.get_settings)
    transfer = _post_transfer(setup, pg_engine, cross_branch=cross_branch)
    first = _open(setup, transfer)
    second_transfer = _send_transfer(
        setup, transfer.sender, transfer.source_wallet, transfer.destination_wallet
    )
    second = _open(setup, replace(transfer, id=second_transfer))
    client = "/api/v1/client/finance/transfer-disputes"
    admin = "/api/v1/admin/finance/transfer-disputes"
    scope_kind = "foundation" if cross_branch else "branch"
    scope_id = setup.foundation_id if cross_branch else setup.branch_id
    reviewer, reviewer_assignment = kyc_reviewer(
        pg_engine, role=f"{scope_kind}_admin", organization_id=scope_id, kind=scope_kind
    )
    assert reviewer_assignment is not None
    missing_mfa = setup.client.get(admin, headers=reviewer)
    assert missing_mfa.status_code == 403
    assert missing_mfa.json()["error"]["code"] == "mfa_recent_proof_required"
    _add_recent_totp_proof(pg_engine, reviewer)

    for path, headers, role in (
        (client, transfer.sender, "sender"),
        (client, transfer.recipient, "recipient"),
        (admin, reviewer, None),
    ):
        response = setup.client.get(path, params={"limit": 1}, headers=headers)
        assert response.status_code == 200, response.text
        assert response.headers["cache-control"] == "no-store"
        page = response.json()
        assert page["next_cursor"] == str(second)
        assert len(page["items"]) == 1
        summary = page["items"][0]
        expected = {
            "dispute_id": str(second),
            "transfer_id": str(second_transfer),
            "opened_at": summary["opened_at"],
            "amount_minor": "150",
            "currency": "KES",
        }
        if role is not None:
            expected["participant_role"] = role
        assert summary == expected
        next_page = setup.client.get(
            path, params={"limit": 1, "cursor": page["next_cursor"]}, headers=headers
        )
        assert next_page.status_code == 200, next_page.text
        assert [row["dispute_id"] for row in next_page.json()["items"]] == [str(first)]
        assert next_page.json()["next_cursor"] is None

    outsider, _, _ = _seed_contribution_client_member(
        setup, pg_engine, email="dispute-discovery-outsider@example.test"
    )
    empty = {"items": [], "next_cursor": None}
    assert setup.client.get(client, headers=outsider).json() == empty
    assert (
        setup.client.get(client, params={"cursor": str(first)}, headers=outsider).status_code == 404
    )
    assert setup.client.get(client, headers=reviewer).status_code == 401
    assert setup.client.get(admin, headers=transfer.sender).status_code == 401
    assert (
        setup.client.get(client, params={"limit": 51}, headers=transfer.sender).status_code == 422
    )

    with Session(pg_engine) as session, session.begin():
        wrong_branch_id = _branch(session, setup.foundation_id).id
        other_foundation = Organization(name="Other test foundation", kind="foundation")
        session.add(other_foundation)
        session.flush()
        other_foundation_id = other_foundation.id
    same_foundation, _ = _admin(pg_engine, "foundation_admin", setup.foundation_id, "foundation")
    same_branch, _ = _admin(pg_engine, "branch_admin", setup.branch_id, "branch")
    wrong_branch, _ = _admin(pg_engine, "branch_admin", wrong_branch_id, "branch")
    wrong_tenant, _ = _admin(pg_engine, "foundation_admin", other_foundation_id, "foundation")
    linked, linked_assignment = _admin(pg_engine, f"{scope_kind}_admin", scope_id, scope_kind)
    with Session(pg_engine) as session, session.begin():
        person = VerifiedPerson(verification_method="manual_photo_id")
        session.add(person)
        session.flush()
        session.add_all(
            [
                IdentityPersonBinding(
                    identity_id=session.get_one(AdminAssignment, linked_assignment).user_id,
                    person_id=person.id,
                ),
                IdentityPersonBinding(identity_id=transfer.recipient_id, person_id=person.id),
            ]
        )
    for headers in (
        wrong_branch,
        wrong_tenant,
        linked,
        same_branch if cross_branch else same_foundation,
    ):
        assert setup.client.get(admin, headers=headers).json() == empty
        assert (
            setup.client.get(admin, params={"cursor": str(first)}, headers=headers).status_code
            == 404
        )
    cbo_admin, _ = _admin(pg_engine, "cbo_admin", setup.cbo_id, "cbo")
    assert setup.client.get(admin, headers=cbo_admin).status_code == 404

    with Session(pg_engine) as session, session.begin():
        reviewer_user_id = session.get_one(AdminAssignment, reviewer_assignment).user_id
        proof = session.scalars(
            select(MfaSessionProof).where(MfaSessionProof.user_id == reviewer_user_id)
        ).one()
        proof.verified_at -= timedelta(minutes=6)
        reviewer_session_id = proof.session_id
    expired_mfa = setup.client.get(admin, headers=reviewer)
    assert expired_mfa.status_code == 403
    assert expired_mfa.json()["error"]["code"] == "mfa_recent_proof_required"
    with Session(pg_engine) as session, session.begin():
        clock = session.execute(select(func.clock_timestamp())).scalar_one()
        session.get_one(MfaSessionProof, reviewer_session_id).verified_at = clock
        assignment = session.get_one(AdminAssignment, reviewer_assignment)
        assignment.state = "revoked"
        assignment.revoked_at = clock
        assignment.version += 1
    assert setup.client.get(admin, headers=reviewer).status_code == 403
    with Session(pg_engine) as session, session.begin():
        clock = session.execute(select(func.clock_timestamp())).scalar_one()
        session.get_one(IdentitySession, reviewer_session_id).revoked_at = clock
        assert session.get_one(FinanceWalletBalance, transfer.source_wallet).posted_minor == 200
        assert (
            session.get_one(FinanceWalletBalance, transfer.destination_wallet).posted_minor == 300
        )
        assert session.get(FinanceTransferDisputeReview, first) is None
        assert session.get(FinanceTransferDisputeReview, second) is None
    assert setup.client.get(admin, headers=reviewer).status_code == 401

    original_rows = finance_transfer_dispute_review._summary_rows

    def revoke_after_page_read(
        session: Session,
        query: Select[UUID, UUID, datetime, int, UUID],
        cursor: UUID | None,
        limit: int,
    ) -> Sequence[Row[UUID, UUID, datetime, int, UUID]]:
        rows = original_rows(session, query, cursor, limit)
        assert rows
        with Session(pg_engine) as update, update.begin():
            recipient_session = update.scalars(
                select(IdentitySession).where(IdentitySession.user_id == transfer.recipient_id)
            ).one()
            recipient_session.revoked_at = update.execute(
                select(func.clock_timestamp())
            ).scalar_one()
        return rows

    monkeypatch.setattr(finance_transfer_dispute_review, "_summary_rows", revoke_after_page_read)
    assert setup.client.get(client, headers=transfer.recipient).status_code == 401


@pytest.mark.postgres
def test_dispute_discovery_counts_denied_cursor_requests_toward_the_rate_budget(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(finance_requests, "get_settings", application.get_settings)
    client, _, _ = _seed_contribution_client_member(
        setup, pg_engine, email="dispute-discovery-cursor@example.test"
    )
    path = "/api/v1/client/finance/transfer-disputes"
    for _ in range(40):
        response = setup.client.get(path, params={"cursor": str(uuid4())}, headers=client)
        assert response.status_code == 404
    limited = setup.client.get(path, headers=client)
    assert limited.status_code == 429
    assert limited.json()["error"]["code"] == "rate_limited"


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
@pytest.mark.parametrize("cross_branch", [False, True])
def test_pre_intake_cbo_reparenting_and_backdated_membership_keep_original_scope(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch, cross_branch: bool
) -> None:
    monkeypatch.setattr(finance_requests, "get_settings", application.get_settings)
    transfer = _post_transfer(setup, pg_engine, cross_branch=cross_branch)
    with Session(pg_engine) as session, session.begin():
        frozen = session.scalars(
            select(FinanceMemberTransferPosting).where(
                FinanceMemberTransferPosting.transfer_id == transfer.id
            )
        ).one()
        assert frozen.recipient_id == transfer.recipient_id
        assert frozen.recipient_membership_id == transfer.membership_id
        assert frozen.recipient_branch_id == transfer.recipient_branch
        assert frozen.sender_branch_id == setup.branch_id
        assert frozen.foundation_id == setup.foundation_id
        origin = session.get_one(Membership, transfer.membership_id)
        other_branch_id = _branch(session, setup.foundation_id).id
        # A shared original Branch would reroute to the new Branch. Separate original
        # Branches would be incorrectly narrowed to a shared Branch after this move.
        session.get_one(Organization, origin.cbo_id).parent_id = (
            setup.branch_id if cross_branch else other_branch_id
        )
        changed_cbo = Organization(
            kind="cbo",
            name="Synthetic late membership",
            parent_id=other_branch_id,
            parent_kind="branch",
        )
        session.add(changed_cbo)
        session.flush()
        session.add(
            Membership(
                user_id=transfer.recipient_id,
                cbo_id=changed_cbo.id,
                state="active",
                starts_at=origin.starts_at + timedelta(milliseconds=1),
            )
        )
    dispute = _open(setup, transfer)
    participant = f"/api/v1/client/finance/transfer-disputes/{dispute}/review"
    admin = f"/api/v1/admin/finance/transfer-disputes/{dispute}/review"
    branch, _ = _admin(pg_engine, "branch_admin", setup.branch_id, "branch")
    other, _ = _admin(pg_engine, "branch_admin", other_branch_id, "branch")
    foundation, _ = _admin(pg_engine, "foundation_admin", setup.foundation_id, "foundation")
    owner, out_of_scope = (foundation, branch) if cross_branch else (branch, foundation)
    receipt = setup.client.get(participant, headers=transfer.recipient)
    assert receipt.status_code == 200 and receipt.json()["state"] == "pending_review", receipt.text
    assert receipt.json()["review_scope_id"] == str(
        setup.foundation_id if cross_branch else setup.branch_id
    )
    assert receipt.json()["review_scope_kind"] == ("foundation" if cross_branch else "branch")
    assert setup.client.get(admin, headers=owner).status_code == 200
    assert setup.client.get(admin, headers=out_of_scope).status_code == 404
    assert setup.client.get(admin, headers=other).status_code == 404
    with (
        pytest.raises(DBAPIError, match="Original member transfer posting evidence is immutable"),
        Session(pg_engine) as session,
        session.begin(),
    ):
        immutable = session.scalars(
            select(FinanceMemberTransferPosting).where(
                FinanceMemberTransferPosting.transfer_id == transfer.id
            )
        ).one()
        immutable.recipient_branch_id = other_branch_id
    if cross_branch:
        with pg_engine.begin() as connection:
            # Simulate imported journal drift on this disposable database. Such drift
            # cannot authorize a review even when the new lines balance each other.
            connection.execute(
                text("""
                INSERT INTO uvse_finance_journal_entry
                    (id, journal_batch_id, line_number, account_id, direction, amount_minor, currency)
                SELECT gen_random_uuid(), original_batch_id, line.number, line.account, line.direction, 1, 'KES'
                FROM uvse_finance_member_transfer_posting proof
                CROSS JOIN LATERAL (VALUES (91, proof.source_ledger_id, 'debit'),
                                           (92, proof.destination_ledger_id, 'credit')) line(number, account, direction)
                WHERE proof.transfer_id = :transfer
            """),
                {"transfer": transfer.id},
            )
        assert setup.client.get(admin, headers=owner).status_code == 404


@pytest.mark.postgres
def test_posted_transfer_with_two_eligible_recipient_memberships_keeps_private_unrouted_receipt(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(finance_requests, "get_settings", application.get_settings)
    with Session(pg_engine) as session, session.begin():
        alternate_branch = _branch(session, setup.foundation_id)
        alternate_cbo = Organization(
            name="Second original CBO",
            kind="cbo",
            parent_kind="branch",
            parent_id=alternate_branch.id,
        )
        session.add(alternate_cbo)
        session.flush()
        alternate_branch_id, alternate_cbo_id = alternate_branch.id, alternate_cbo.id
    transfer = _post_transfer(
        setup, pg_engine, cross_branch=False, recipient_secondary_cbo=alternate_cbo_id
    )
    with Session(pg_engine) as session:
        posting = session.scalars(
            select(FinanceMemberTransferPosting).where(
                FinanceMemberTransferPosting.transfer_id == transfer.id
            )
        ).one()
        memberships = session.scalars(
            select(Membership).where(
                Membership.user_id == transfer.recipient_id,
                Membership.state == "active",
                Membership.starts_at <= posting.settled_at,
            )
        ).all()
        assert {member.cbo_id for member in memberships} == {setup.cbo_id, alternate_cbo_id}
        assert posting.recipient_id == transfer.recipient_id
        assert posting.recipient_membership_id is None
        assert posting.recipient_cbo_id is None and posting.recipient_branch_id is None
        assert posting.foundation_id == setup.foundation_id
        original = session.get_one(FinanceJournalBatch, posting.original_batch_id)
        assert original.source_type == "finance.transfer" and original.source_id == transfer.id
        original_batch_id = original.id
        entries = session.execute(
            select(
                FinanceJournalEntry.account_id,
                FinanceJournalEntry.direction,
                FinanceJournalEntry.amount_minor,
            ).where(FinanceJournalEntry.journal_batch_id == original.id)
        ).all()
        assert set(entries) == {
            (posting.source_ledger_id, "debit", 150),
            (posting.destination_ledger_id, "credit", 150),
        }

    dispute = _open(setup, transfer)
    participant = f"/api/v1/client/finance/transfer-disputes/{dispute}/review"
    payer_receipt = setup.client.get(participant, headers=transfer.sender)
    recipient_receipt = setup.client.get(participant, headers=transfer.recipient)
    assert payer_receipt.status_code == recipient_receipt.status_code == 200
    receipt = payer_receipt.json()
    assert recipient_receipt.json() == receipt
    assert receipt["state"] == "pending_unrouted"
    assert (
        receipt["original_batch_id"] == str(original_batch_id) and receipt["amount_minor"] == "150"
    )
    assert receipt["provenance_sha256"] is None
    assert receipt["review_scope_id"] is None and receipt["review_scope_kind"] is None
    outsider, _, _ = _seed_contribution_client_member(
        setup, pg_engine, email="dispute-ambiguous-outsider@example.test"
    )
    assert setup.client.get(participant, headers=outsider).status_code == 404

    admin = f"/api/v1/admin/finance/transfer-disputes/{dispute}/review"
    for scope_kind, scope_id in (
        ("branch", setup.branch_id),
        ("branch", alternate_branch_id),
        ("foundation", setup.foundation_id),
    ):
        reviewer, _ = _admin(pg_engine, f"{scope_kind}_admin", scope_id, scope_kind)
        assert setup.client.get(admin, headers=reviewer).status_code == 404
        decision = setup.client.post(
            admin,
            headers=reviewer,
            json={"decision": "approved", "amount_minor": "150", "provenance_sha256": "a" * 64},
        )
        assert decision.status_code == 404, decision.text
    with Session(pg_engine) as session:
        assert session.get(FinanceTransferDisputeReview, dispute) is None
        assert not _is_authorized(session, dispute)


@pytest.mark.postgres
def test_legacy_dispute_retains_its_receipt_without_inferred_routing(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    from conftest import migrate, migration_config

    from alembic import command

    monkeypatch.setattr(finance_requests, "get_settings", application.get_settings)
    with monkeypatch.context() as legacy:
        legacy.setattr(
            finance_requests,
            "_capture_member_transfer_posting",
            lambda _session, _transfer, _actor: None,
        )
        transfer = _post_transfer(setup, pg_engine, cross_branch=False)
    with pg_engine.begin() as connection:
        config = migration_config()
        config.attributes["connection"] = connection
        command.downgrade(config, "0138_member_transfer_dispute")
    dispute = _open(setup, transfer)
    migrate(pg_engine)
    url = f"/api/v1/client/finance/transfer-disputes/{dispute}/review"
    review = setup.client.get(url, headers=transfer.recipient)
    assert review.status_code == 200 and review.json()["state"] == "pending_unrouted", review.text
    assert review.json()["review_scope_id"] is None
    assert review.json()["transfer_id"] == str(transfer.id)
    for headers, role in ((transfer.sender, "sender"), (transfer.recipient, "recipient")):
        page = setup.client.get("/api/v1/client/finance/transfer-disputes", headers=headers)
        assert page.status_code == 200, page.text
        assert [
            (item["dispute_id"], item["participant_role"]) for item in page.json()["items"]
        ] == [(str(dispute), role)]
    branch, _ = _admin(pg_engine, "branch_admin", setup.branch_id, "branch")
    no_routing = setup.client.get("/api/v1/admin/finance/transfer-disputes", headers=branch)
    assert no_routing.status_code == 200
    assert no_routing.json() == {"items": [], "next_cursor": None}
    assert (
        setup.client.get(
            f"/api/v1/admin/finance/transfer-disputes/{dispute}/review", headers=branch
        ).status_code
        == 404
    )
    with pytest.raises(DBAPIError, match="original scope evidence require retention"):
        with pg_engine.begin() as connection:
            config = migration_config()
            config.attributes["connection"] = connection
            command.downgrade(config, "0138_member_transfer_dispute")


@pytest.mark.postgres
def test_original_posting_evidence_blocks_downgrade_even_without_a_dispute(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    from conftest import migration_config

    from alembic import command

    monkeypatch.setattr(finance_requests, "get_settings", application.get_settings)
    transfer = _post_transfer(setup, pg_engine, cross_branch=False)
    with pytest.raises(DBAPIError, match="original scope evidence require retention"):
        with pg_engine.begin() as connection:
            config = migration_config()
            config.attributes["connection"] = connection
            command.downgrade(config, "0138_member_transfer_dispute")
    assert _open(setup, transfer)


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
