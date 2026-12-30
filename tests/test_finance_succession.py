"""Verify historical custody and private sandbox succession evidence without settlement."""

from concurrent.futures import ThreadPoolExecutor
from uuid import UUID, uuid4

import pytest
from sqlalchemy import Engine, func, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session
from test_finance_group_penalty_waivers import group_waiver as group_waiver
from test_finance_mgr_recovery import recovery_case as recovery_case
from test_finance_share_capital_issuer_terms import _key
from test_finance_transfer_dispute_review import _post_transfer
from test_finance_welfare_uses import _admin
from test_share_capital_redemption_quotes import RedemptionFixture
from test_share_capital_redemption_quotes import (
    branch_issued_redemption_lot as branch_issued_redemption_lot,
)
from test_share_capital_redemption_quotes import issued_redemption_lot as issued_redemption_lot
from test_signup_http import Setup
from test_signup_http import setup as setup

from uvse_api.api.journeys import application, finance_requests
from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.domains.finance.holds.models import FinanceHold
from uvse_api.domains.finance.ledger.models import FinanceJournalBatch
from uvse_api.domains.finance.share_capital.models import FinanceShareCapitalPurchase
from uvse_api.domains.finance.succession.models import (
    FinanceSuccessionClaim,
    FinanceSuccessionDecision,
)
from uvse_api.domains.iam.persons.models import IdentityPersonBinding, VerifiedPerson
from uvse_api.domains.organizations.models import AdminAssignment, Membership, Organization

pytestmark = pytest.mark.postgres


def _claims(branch: UUID) -> str:
    return f"/api/v1/admin/finance/succession/branches/{branch}/claims"


def _evidence(membership_id: UUID) -> dict[str, str]:
    return {
        "source_membership_id": str(membership_id),
        "private_evidence_id": str(uuid4()),
        "private_evidence_sha256": "b" * 64,
    }


def _finance_counts(session: Session) -> tuple[int | None, int | None]:
    return (
        session.scalar(select(func.count()).select_from(FinanceJournalBatch)),
        session.scalar(select(func.count()).select_from(FinanceHold)),
    )


def test_original_membership_custody_reviews_succession_evidence_once(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(finance_requests, "get_settings", application.get_settings)
    source = _post_transfer(setup, pg_engine, cross_branch=True)
    original = source.recipient_branch
    branch, branch_assignment = _admin(pg_engine, "branch_admin", original, "branch")
    wrong_branch, _ = _admin(pg_engine, "branch_admin", setup.branch_id, "branch")
    foundation, _ = _admin(pg_engine, "foundation_admin", setup.foundation_id, "foundation")
    linked_foundation, linked_assignment = _admin(
        pg_engine, "foundation_admin", setup.foundation_id, "foundation"
    )
    with Session(pg_engine) as session, session.begin():
        now = session.execute(select(func.clock_timestamp())).scalar_one()
        membership = session.get_one(Membership, source.membership_id)
        membership.state, membership.revoked_at = "revoked", now
        same_person = VerifiedPerson(verification_method="manual_photo_id")
        session.add(same_person)
        session.flush()
        session.add_all(
            IdentityPersonBinding(
                identity_id=session.get_one(AdminAssignment, assignment).user_id,
                person_id=same_person.id,
            )
            for assignment in (branch_assignment, linked_assignment)
        )
        before = _finance_counts(session)

    body = _evidence(source.membership_id) | {"posted_transfer_id": str(source.id)}
    endpoint = _claims(original)
    assert setup.client.post(endpoint, headers=_key(foundation), json=body).status_code == 404
    assert (
        setup.client.post(
            _claims(setup.branch_id), headers=_key(wrong_branch), json=body
        ).status_code
        == 404
    )
    assert setup.client.get(endpoint, headers=source.recipient).status_code == 401
    assert (
        setup.client.post(
            endpoint, headers=_key(branch), json=body | {"source_membership_id": str(uuid4())}
        ).status_code
        == 404
    )

    filing_key = _key(branch)
    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(setup.client.post, endpoint, headers=filing_key, json=body)
        replay = pool.submit(setup.client.post, endpoint, headers=filing_key, json=body)
        filed = first.result()
        filed_again = replay.result()
    assert filed.status_code == filed_again.status_code == 201, (filed.text, filed_again.text)
    public = filed.json()
    assert public == filed_again.json()
    assert filed.headers["cache-control"] == "no-store"
    assert public["state"] == "awaiting_branch_verification"
    assert public["private_evidence_id"] == body["private_evidence_id"]
    assert str(source.recipient_id) not in filed.text and str(source.id) not in filed.text
    assert (
        setup.client.post(
            endpoint, headers=filing_key, json=body | {"private_evidence_sha256": "a" * 64}
        ).status_code
        == 409
    )
    detail = f"{endpoint}/{public['claim_id']}"
    verification = {"terms_sha256": public["terms_sha256"], "outcome": "verified"}
    outcome = verification | {"outcome": "evidence_reviewed"}
    assert setup.client.get(detail, headers=wrong_branch).status_code == 404
    assert setup.client.get(detail, headers=foundation).json() == public
    assert (
        setup.client.post(
            f"{detail}/foundation-review", headers=_key(foundation), json=outcome
        ).status_code
        == 409
    )
    assert (
        setup.client.post(
            f"{detail}/branch-verification",
            headers=_key(branch),
            json=verification | {"terms_sha256": "f" * 64},
        ).status_code
        == 409
    )
    verified = setup.client.post(
        f"{detail}/branch-verification", headers=_key(branch), json=verification
    )
    assert verified.status_code == 200 and verified.json()["state"] == "awaiting_foundation_review"
    assert (
        setup.client.post(
            f"{detail}/foundation-review", headers=_key(linked_foundation), json=outcome
        ).status_code
        == 403
    )
    review_key = _key(foundation)
    reviewed = setup.client.post(f"{detail}/foundation-review", headers=review_key, json=outcome)
    assert reviewed.status_code == 200, reviewed.text
    assert reviewed.json()["foundation_outcome"] == "evidence_reviewed"
    assert reviewed.json()["state"] == "review_recorded"
    assert (
        setup.client.post(f"{detail}/foundation-review", headers=review_key, json=outcome).json()
        == reviewed.json()
    )
    assert setup.client.get(endpoint, headers=foundation).json()["items"] == [reviewed.json()]

    case_id = UUID(public["claim_id"])
    with Session(pg_engine) as session:
        claim = session.get_one(FinanceSuccessionClaim, case_id)
        assert (claim.subject_id, claim.branch_id) == (source.recipient_id, original)
        assert session.scalar(select(func.count()).select_from(FinanceSuccessionClaim)) == 1
        assert session.scalar(select(func.count()).select_from(FinanceSuccessionDecision)) == 2
        assert _finance_counts(session) == before
        audits = session.scalars(
            select(AuditRecord).where(
                AuditRecord.resource_id == case_id,
                AuditRecord.resource_type == "finance_succession_claim",
            )
        ).all()
        assert {audit.action for audit in audits} == {
            "finance.succession.claim_opened",
            "finance.succession.branch_evidence_recorded",
            "finance.succession.foundation_evidence_reviewed",
        }
        assert all(audit.scope_id == original for audit in audits)
        assert all(body["private_evidence_id"] not in str(audit.details) for audit in audits)
    with (
        pytest.raises(DBAPIError, match="Succession evidence is immutable"),
        pg_engine.begin() as connection,
    ):
        connection.execute(
            text("DELETE FROM uvse_finance_succession_decision WHERE claim_id = :claim"),
            {"claim": case_id},
        )

    with Session(pg_engine) as session, session.begin():
        branch_row = session.get_one(Organization, original)
        replacement = Organization(kind="foundation", name="Synthetic successor Foundation")
        session.add(replacement)
        session.flush()
        branch_row.parent_id = replacement.id
        new_parent_id = replacement.id
    new_parent, _ = _admin(pg_engine, "foundation_admin", new_parent_id, "foundation")
    assert setup.client.get(detail, headers=new_parent).status_code == 404
    assert setup.client.get(endpoint, headers=new_parent).json()["items"] == []
    assert setup.client.post(endpoint, headers=filing_key, json=body).status_code == 404


@pytest.mark.parametrize("issuance", ["issued_redemption_lot", "branch_issued_redemption_lot"])
def test_confirmed_share_purchase_can_anchor_evidence_review_without_transfer(
    setup: Setup,
    pg_engine: Engine,
    request: pytest.FixtureRequest,
    issuance: str,
) -> None:
    issued = request.getfixturevalue(issuance)
    assert isinstance(issued, RedemptionFixture)
    with Session(pg_engine) as session:
        purchase = session.get_one(FinanceShareCapitalPurchase, issued.purchase_id)
        data = _evidence(purchase.membership_id) | {
            "confirmed_share_purchase_id": str(issued.purchase_id)
        }
        before = _finance_counts(session)
    endpoint = _claims(issued.custody_id)
    filed = setup.client.post(endpoint, headers=_key(issued.branch), json=data)
    assert filed.status_code == 201, filed.text
    detail = f"{endpoint}/{filed.json()['claim_id']}"
    terms = {"terms_sha256": filed.json()["terms_sha256"]}
    unable = setup.client.post(
        f"{detail}/branch-verification",
        headers=_key(issued.branch),
        json=terms | {"outcome": "unable_to_verify"},
    )
    assert unable.status_code == 200, unable.text
    assert (
        setup.client.post(
            f"{detail}/foundation-review",
            headers=_key(issued.foundation),
            json=terms | {"outcome": "evidence_reviewed"},
        ).status_code
        == 409
    )
    escalated = setup.client.post(
        f"{detail}/foundation-review",
        headers=_key(issued.foundation),
        json=terms | {"outcome": "needs_legal_review"},
    )
    assert escalated.status_code == 200, escalated.text
    assert escalated.json()["foundation_outcome"] == "needs_legal_review"
    with Session(pg_engine) as session:
        claim = session.get_one(FinanceSuccessionClaim, UUID(filed.json()["claim_id"]))
        assert claim.confirmed_purchase_id == issued.purchase_id
        assert claim.posting_id is None
        assert _finance_counts(session) == before
