"""Emergency priority follows exact ordinary payment scope and never settles a request."""

from dataclasses import dataclass, field
from datetime import timedelta
from secrets import token_urlsafe
from uuid import UUID, uuid4

import pytest
from sqlalchemy import Engine, func, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session
from test_finance_transfer_dispute_review import _branch
from test_finance_welfare_contributions import prepare_welfare_payer
from test_finance_welfare_uses import _admin
from test_signup_http import Setup, _seed_contribution_client_member, kyc_reviewer
from test_signup_http import setup as setup

from uvse_api.api.journeys import application, finance_requests
from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.domains.audit.records.service import append_audit
from uvse_api.domains.finance.holds.models import FinanceHold
from uvse_api.domains.finance.ledger.models import FinanceJournalBatch
from uvse_api.domains.finance.ledger.service import JournalLine, ensure_account, post_journal
from uvse_api.domains.finance.requests.emergency_review_models import (
    FinanceEmergencyReview,
    FinanceEmergencyReviewScope,
)
from uvse_api.domains.finance.requests.models import FinanceApprovalDecision, FinanceRequest
from uvse_api.domains.finance.wallets.models import FinanceWallet, FinanceWalletBalance
from uvse_api.domains.finance.wallets.service import (
    ensure_organization_wallet,
    ensure_personal_wallet,
)
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.persons.models import IdentityPersonBinding, VerifiedPerson
from uvse_api.domains.iam.profiles.models import Profile
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.organizations.models import (
    AdminAssignment,
    ExecutiveAppointment,
    Membership,
    Organization,
)
from uvse_api.domains.organizations.service import SqlOrganizationAuthority

_ADMIN = "/api/v1/admin/finance/emergency-reviews"
_QUEUE = "/api/v1/admin/finance/requests"
_CLIENT = "/api/v1/client/finance/requests"
_REASON = "Urgent payment for confirmed supplier deadline"


@pytest.fixture(autouse=True)
def _normal_payment_settings(setup: Setup, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(finance_requests, "get_settings", application.get_settings)


@dataclass(frozen=True)
class PaymentFixture:
    requester: dict[str, str] = field(repr=False)
    requester_id: UUID
    recipients: tuple[UUID, ...]
    source_wallet: UUID
    destination_wallets: tuple[UUID, ...]
    scope_id: UUID
    ordinary_reviewer: dict[str, str] = field(repr=False)

    def create_request(self, setup: Setup) -> UUID:
        client = setup.client
        quote = client.post(
            "/api/v1/client/finance/quotes",
            headers={**self.requester, "Idempotency-Key": token_urlsafe(24)},
            json={
                "operation": "internal_transfer",
                "source_wallet_id": str(self.source_wallet),
                "amount_minor": "1000",
                "allocations": [
                    {
                        "destination_wallet_id": str(wallet),
                        "amount_minor": 1000 // len(self.destination_wallets),
                    }
                    for wallet in self.destination_wallets
                ],
            },
        )
        assert quote.status_code == 201, quote.text
        created = client.post(
            _CLIENT,
            headers={**self.requester, "Idempotency-Key": token_urlsafe(24)},
            json={"quote_id": quote.json()["quote_id"], "wallet_pin": "123456"},
        )
        assert created.status_code == 201, created.text
        assert created.json()["state"] == "pending_approval"
        assert created.json()["revision"] == 1
        return UUID(created.json()["request_id"])


def _payment(setup: Setup, engine: Engine, *, kind: str = "group") -> PaymentFixture:
    requester, requester_wallet_id = prepare_welfare_payer(setup, engine, amount_minor=100)
    scope_id = setup.group_id if kind == "group" else setup.cbo_id
    role = "group_leader" if kind == "group" else "cbo_admin"
    ordinary_reviewer, assignment_id = _admin(engine, role, scope_id, kind)
    recipients: list[UUID] = []
    for _ in range(2):
        _, recipient, _ = _seed_contribution_client_member(
            setup,
            engine,
            email=f"test-emergency-payee-{uuid4()}@example.com",
            group_id=setup.group_id,
        )
        recipients.append(recipient)

    with Session(engine) as session, session.begin():
        requester_id = session.get_one(FinanceWallet, requester_wallet_id).identity_id
        assert requester_id is not None
        session.get_one(Identity, requester_id).email = f"emergency-requester-{uuid4()}@example.com"
        reviewer_identity = session.get_one(AdminAssignment, assignment_id).user_id
        session.get_one(
            Identity, reviewer_identity
        ).email = f"emergency-source-reviewer-{uuid4()}@example.com"
        membership = session.execute(
            select(Membership).where(Membership.user_id == requester_id)
        ).scalar_one()
        session.add(
            ExecutiveAppointment(
                membership_id=membership.id,
                member_user_id=requester_id,
                organization_id=scope_id,
                organization_kind=kind,
                office="secretary",
                state="active",
                appointed_by=reviewer_identity,
            )
        )
        wallets: list[UUID] = []
        for recipient in recipients:
            session.add(
                Profile(
                    user_id=recipient,
                    first_name="Synthetic",
                    last_name="Recipient",
                    phone="+254711111112",
                    revision=1,
                )
            )
            wallets.append(ensure_personal_wallet(session, identity_id=recipient).id)
        scope = SqlOrganizationAuthority(session).scope(scope_id)
        assert scope is not None
        source = ensure_organization_wallet(session, scope=scope)
        cash = ensure_account(
            session,
            code="finance:test:emergency-review:cash",
            name="Emergency review test cash",
            account_type="asset",
            normal_side="debit",
        )
        audit = append_audit(
            session,
            actor_type="system",
            action="finance.test.wallet_funded",
            resource_type="finance_wallet",
            resource_id=source.id,
            request_id=uuid4(),
            outcome="success",
        )
        post_journal(
            session,
            source_type="test.emergency_review.funding",
            source_id=uuid4(),
            audit_record_id=audit.id,
            lines=(
                JournalLine(cash, "debit", 10_000),
                JournalLine(source.ledger_account_id, "credit", 10_000),
            ),
        )
        source_id = source.id
    return PaymentFixture(
        requester,
        requester_id,
        tuple(recipients),
        source_id,
        tuple(wallets),
        scope_id,
        ordinary_reviewer,
    )


def _submit(setup: Setup, fixture: PaymentFixture, request_id: UUID) -> None:
    path = f"{_CLIENT}/{request_id}/emergency-review"
    original = setup.client.post(
        path, headers=fixture.requester, json={"request_revision": 1, "reason": _REASON}
    )
    assert original.status_code == 201, original.text
    assert original.headers["cache-control"] == "no-store"
    assert original.json()["state"] == "pending"
    assert original.json()["priority_active"] is False


def _decision(setup: Setup, request_id: UUID, headers: dict[str, str], decision: str = "approved"):
    return setup.client.post(
        f"{_ADMIN}/{request_id}/decision",
        headers=headers,
        json={"request_revision": 1, "decision": decision},
    )


@pytest.mark.postgres
@pytest.mark.parametrize("kind", ["group", "cbo"])
def test_exact_emergency_priority_only_orders_the_scoped_normal_queue(
    setup: Setup, pg_engine: Engine, kind: str
) -> None:
    fixture = _payment(setup, pg_engine, kind=kind)
    oldest = fixture.create_request(setup)
    latest = fixture.create_request(setup)
    reviewer, _ = _admin(pg_engine, "branch_admin", setup.branch_id, "branch")
    path = f"{_CLIENT}/{oldest}/emergency-review"
    unrelated, _, _ = _seed_contribution_client_member(
        setup, pg_engine, email=f"emergency-other-{uuid4()}@example.com", group_id=setup.group_id
    )
    assert setup.client.get(path, headers=unrelated).status_code == 404
    assert (
        setup.client.post(
            path, headers=fixture.requester, json={"request_revision": 2, "reason": _REASON}
        ).status_code
        == 409
    )
    _submit(setup, fixture, oldest)
    retry = setup.client.post(
        path, headers=fixture.requester, json={"request_revision": 1, "reason": _REASON}
    )
    assert retry.status_code == 200, retry.text
    assert (
        setup.client.post(
            path,
            headers=fixture.requester,
            json={"request_revision": 1, "reason": "Conflicting request"},
        ).status_code
        == 409
    )
    assert (
        setup.client.get(f"{_ADMIN}/{oldest}", headers=fixture.ordinary_reviewer).status_code == 403
    )
    listed = setup.client.get(_ADMIN, headers=reviewer)
    assert listed.status_code == 200, listed.text
    assert [item["request_id"] for item in listed.json()["items"]] == [str(oldest)]
    params = {"organization_id": str(fixture.scope_id), "limit": 1}
    normal = setup.client.get(_QUEUE, headers=fixture.ordinary_reviewer, params=params)
    assert normal.status_code == 200, normal.text
    assert normal.json()["items"][0]["request_id"] == str(latest)
    assert not normal.json()["items"][0]["emergency_priority"]
    assert normal.json()["next_cursor"]
    for marker in (normal.json()["next_cursor"], str(latest)):
        ordinary_page = setup.client.get(
            _QUEUE, headers=fixture.ordinary_reviewer, params={**params, "cursor": marker}
        )
        assert ordinary_page.status_code == 200, ordinary_page.text
        assert [item["request_id"] for item in ordinary_page.json()["items"]] == [str(oldest)]

    result = _decision(setup, oldest, reviewer)
    assert result.status_code == 200, result.text
    assert result.json()["state"] == "approved"
    assert result.json()["priority_active"] is True
    assert _decision(setup, oldest, reviewer).json() == result.json()
    assert _decision(setup, oldest, reviewer, "declined").status_code == 409
    audit = setup.client.get(
        "/api/v1/admin/audit", headers=reviewer, params={"organization_id": str(setup.branch_id)}
    )
    assert audit.status_code == 200 and "finance.emergency_review." not in audit.text
    prioritized = setup.client.get(_QUEUE, headers=fixture.ordinary_reviewer, params=params)
    assert prioritized.json()["items"][0]["request_id"] == str(oldest)
    assert prioritized.json()["items"][0]["emergency_priority"] is True
    assert _REASON not in prioritized.text
    assert prioritized.json()["items"][0]["completed_approvals"] == 0
    page = setup.client.get(
        _QUEUE,
        headers=fixture.ordinary_reviewer,
        params={**params, "cursor": prioritized.json()["next_cursor"]},
    )
    assert page.json()["items"][0]["request_id"] == str(latest)

    with Session(pg_engine) as session:
        payment = session.get_one(FinanceRequest, oldest)
        case = session.get_one(FinanceEmergencyReview, oldest)
        assert payment.state == "pending_approval" and payment.revision == 1
        assert payment.journal_batch_id is None
        assert (
            session.scalar(
                select(FinanceApprovalDecision).where(FinanceApprovalDecision.request_id == oldest)
            )
            is None
        )
        hold = session.scalar(select(FinanceHold).where(FinanceHold.source_id == oldest))
        assert hold is not None and hold.state == "active" and hold.amount_minor == 1000
        assert session.get_one(FinanceWalletBalance, fixture.source_wallet).held_minor == 2000
        assert (
            session.scalar(
                select(FinanceJournalBatch).where(FinanceJournalBatch.source_id == oldest)
            )
            is None
        )
        assert _REASON not in case.reason_ciphertext
        assert case.decision_audit_id is not None
        record = session.get_one(AuditRecord, case.decision_audit_id)
        assert record.scope_id == setup.branch_id and record.details["version"] == 1
        assert _REASON not in str(record.details)
        assert (
            session.scalar(select(func.uvse_finance_emergency_priority(oldest, payment.expires_at)))
            is False
        )

    ordinary_path = f"{_QUEUE}/{oldest}/decision"
    forbidden = setup.client.post(
        ordinary_path,
        headers={**reviewer, "Idempotency-Key": token_urlsafe(24)},
        json={"approve": True},
    )
    assert forbidden.status_code == 403
    authorized = setup.client.post(
        ordinary_path,
        headers={**fixture.ordinary_reviewer, "Idempotency-Key": token_urlsafe(24)},
        json={"approve": True},
    )
    assert authorized.status_code == 200, authorized.text
    assert authorized.json()["request"]["state"] == "posted"
    assert setup.client.get(path, headers=fixture.requester).json()["priority_active"] is False
    stale = setup.client.get(
        _QUEUE,
        headers=fixture.ordinary_reviewer,
        params={**params, "cursor": prioritized.json()["next_cursor"]},
    )
    assert stale.status_code == 409, stale.text
    assert stale.json()["error"]["code"] == "finance_request_cursor_stale"
    restart = setup.client.get(_QUEUE, headers=fixture.ordinary_reviewer, params=params)
    assert restart.json()["items"][0]["request_id"] == str(latest)


@pytest.mark.postgres
def test_linked_or_wrong_branch_reviewers_and_original_scope_drift_are_denied(
    setup: Setup, pg_engine: Engine
) -> None:
    fixture = _payment(setup, pg_engine)
    first = fixture.create_request(setup)
    second = fixture.create_request(setup)
    _submit(setup, fixture, first)
    reviewer, reviewer_assignment = _admin(pg_engine, "branch_admin", setup.branch_id, "branch")
    with Session(pg_engine) as session, session.begin():
        wrong_branch = _branch(session, setup.foundation_id).id
        reviewer_id = session.get_one(AdminAssignment, reviewer_assignment).user_id
        person = VerifiedPerson(verification_method="manual_photo_id")
        session.add(person)
        session.flush()
        for identity_id in (reviewer_id, fixture.recipients[-1]):
            session.add(IdentityPersonBinding(identity_id=identity_id, person_id=person.id))
    wrong, _ = _admin(pg_engine, "branch_admin", wrong_branch, "branch")
    assert setup.client.get(f"{_ADMIN}/{first}", headers=wrong).status_code == 404
    assert _decision(setup, first, wrong).status_code == 404
    assert _decision(setup, first, reviewer).status_code == 404
    assert setup.client.get(_ADMIN, headers=reviewer).json()["items"] == []
    no_proof, _ = kyc_reviewer(
        pg_engine, role="branch_admin", organization_id=setup.branch_id, kind="branch"
    )
    assert _decision(setup, first, no_proof).status_code == 403
    assert _decision(setup, first, no_proof).json()["error"]["code"] == "mfa_recent_proof_required"
    with Session(pg_engine) as session, session.begin():
        cbo = session.get_one(Organization, setup.cbo_id)
        cbo.parent_id = wrong_branch
    drift = setup.client.post(
        f"{_CLIENT}/{second}/emergency-review",
        headers=fixture.requester,
        json={"request_revision": 1, "reason": _REASON},
    )
    assert drift.status_code == 409, drift.text
    assert _decision(setup, first, wrong).status_code == 404
    with Session(pg_engine) as session:
        assert session.get_one(FinanceEmergencyReviewScope, second).branch_id == setup.branch_id


@pytest.mark.postgres
def test_emergency_case_wait_conflict_expiry_and_retained_evidence(
    setup: Setup, pg_engine: Engine
) -> None:
    fixture = _payment(setup, pg_engine)
    pending = fixture.create_request(setup)
    _submit(setup, fixture, pending)
    reviewer, reviewer_assignment = _admin(pg_engine, "branch_admin", setup.branch_id, "branch")
    with Session(pg_engine) as session, session.begin():
        session.scalar(select(FinanceRequest).where(FinanceRequest.id == pending).with_for_update())
        conflict = _decision(setup, pending, reviewer)
        assert conflict.status_code == 409, conflict.text
        assert conflict.json()["error"]["code"] == "emergency_review_busy"
    with Session(pg_engine) as session, session.begin():
        revoked_session = session.execute(
            select(IdentitySession).where(IdentitySession.assignment_id == reviewer_assignment)
        ).scalar_one()
        revoked_session.revoked_at = session.execute(select(func.clock_timestamp())).scalar_one()
    assert _decision(setup, pending, reviewer).status_code == 401
    fresh, _ = _admin(pg_engine, "branch_admin", setup.branch_id, "branch")
    declined = _decision(setup, pending, fresh, "declined")
    assert declined.status_code == 200, declined.text
    assert declined.json()["priority_active"] is False
    with Session(pg_engine) as session:
        with (
            pytest.raises(DBAPIError, match="Emergency review history is immutable"),
            session.begin_nested(),
        ):
            session.execute(
                text(
                    "UPDATE uvse_finance_emergency_review SET decision = 'approved' WHERE request_id = :r"
                ),
                {"r": pending},
            )
        with (
            pytest.raises(DBAPIError, match="Original emergency review scope is immutable"),
            session.begin_nested(),
        ):
            session.execute(
                text("DELETE FROM uvse_finance_emergency_review_scope WHERE request_id = :r"),
                {"r": pending},
            )
        expires_at = session.get_one(FinanceRequest, pending).expires_at
        assert (
            session.scalar(
                select(
                    func.uvse_finance_emergency_priority(pending, expires_at + timedelta(seconds=1))
                )
            )
            is False
        )


@pytest.mark.postgres
def test_original_and_new_branches_cannot_read_private_cases_after_reparent(
    setup: Setup, pg_engine: Engine
) -> None:
    fixture = _payment(setup, pg_engine)
    pending = fixture.create_request(setup)
    approved = fixture.create_request(setup)
    _submit(setup, fixture, pending)
    _submit(setup, fixture, approved)
    reviewer, _ = _admin(pg_engine, "branch_admin", setup.branch_id, "branch")
    approved_before = _decision(setup, approved, reviewer)
    assert approved_before.status_code == 200, approved_before.text
    assert approved_before.json()["priority_active"] is True
    assert setup.client.get(f"{_ADMIN}/{pending}", headers=reviewer).json()["reason"] == _REASON
    with Session(pg_engine) as session, session.begin():
        destination_branch = _branch(session, setup.foundation_id).id
        session.get_one(Organization, setup.cbo_id).parent_id = destination_branch
    new_reviewer, _ = _admin(pg_engine, "branch_admin", destination_branch, "branch")
    for reviewer_headers in (reviewer, new_reviewer):
        assert setup.client.get(_ADMIN, headers=reviewer_headers).json()["items"] == []
        for request_id in (pending, approved):
            detail = setup.client.get(f"{_ADMIN}/{request_id}", headers=reviewer_headers)
            assert detail.status_code == 404, detail.text
            assert _REASON not in detail.text
            attempted_decision = _decision(setup, request_id, reviewer_headers)
            assert attempted_decision.status_code == 404, attempted_decision.text
            assert _REASON not in attempted_decision.text
    for request_id, state in ((pending, "pending"), (approved, "approved")):
        retained = setup.client.get(
            f"{_CLIENT}/{request_id}/emergency-review", headers=fixture.requester
        )
        assert retained.status_code == 200, retained.text
        assert retained.json()["reason"] == _REASON
        assert retained.json()["state"] == state
        assert retained.json()["priority_active"] is False


@pytest.mark.postgres
def test_priority_cursor_restarts_after_rank_changes_on_a_still_pending_payment(
    setup: Setup, pg_engine: Engine
) -> None:
    fixture = _payment(setup, pg_engine)
    earliest = fixture.create_request(setup)
    boundary = fixture.create_request(setup)
    latest = fixture.create_request(setup)
    _submit(setup, fixture, boundary)
    reviewer, assignment_id = _admin(pg_engine, "branch_admin", setup.branch_id, "branch")
    assert _decision(setup, boundary, reviewer).status_code == 200
    params = {"organization_id": str(fixture.scope_id), "limit": 1}
    first = setup.client.get(_QUEUE, headers=fixture.ordinary_reviewer, params=params)
    assert first.status_code == 200, first.text
    assert first.json()["items"][0]["request_id"] == str(boundary)
    assert first.json()["items"][0]["emergency_priority"] is True
    ranked_cursor = first.json()["next_cursor"]
    assert ranked_cursor
    with Session(pg_engine) as session, session.begin():
        actor_id = session.get_one(AdminAssignment, assignment_id).user_id
        person = VerifiedPerson(verification_method="manual_photo_id")
        session.add(person)
        session.flush()
        for identity_id in (actor_id, fixture.recipients[0]):
            session.add(IdentityPersonBinding(identity_id=identity_id, person_id=person.id))
    for cursor in (ranked_cursor, str(boundary)):
        stale = setup.client.get(
            _QUEUE, headers=fixture.ordinary_reviewer, params={**params, "cursor": cursor}
        )
        assert stale.status_code == 409, stale.text
        assert stale.json()["error"]["code"] == "finance_request_cursor_stale"
    restarted = setup.client.get(_QUEUE, headers=fixture.ordinary_reviewer, params=params)
    assert restarted.json()["items"][0]["request_id"] == str(latest)
    page = setup.client.get(
        _QUEUE, headers=fixture.ordinary_reviewer, params={**params, "cursor": str(latest)}
    )
    assert page.json()["items"][0]["request_id"] == str(boundary)
    assert page.json()["items"][0]["state"] == "pending_approval"
    assert page.json()["items"][0]["emergency_priority"] is False
    assert page.json()["next_cursor"]
    final_page = setup.client.get(
        _QUEUE,
        headers=fixture.ordinary_reviewer,
        params={**params, "cursor": page.json()["next_cursor"]},
    )
    assert final_page.status_code == 200, final_page.text
    assert [item["request_id"] for item in final_page.json()["items"]] == [str(earliest)]
