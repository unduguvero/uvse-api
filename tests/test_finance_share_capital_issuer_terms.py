"""A custody Branch and its Foundation authorize one exact synthetic share class."""

from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import pytest
from sqlalchemy import Engine, func, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session
from test_finance_lending_api import _add_recent_totp_proof
from test_signup_http import Setup, kyc_reviewer
from test_signup_http import setup as setup

from uvse_api.api.journeys import application, finance_requests
from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.domains.finance.ledger.models import FinanceJournalBatch
from uvse_api.domains.finance.share_capital.policy_models import (
    CAPITAL_POLICY_APPROVAL_ACTION,
    FinanceShareCapitalIssuerApproval,
    FinanceShareCapitalIssuerTerms,
)
from uvse_api.domains.iam.persons.models import IdentityPersonBinding, VerifiedPerson
from uvse_api.domains.organizations.models import AdminAssignment, Organization

pytestmark = pytest.mark.postgres


def _key(headers: dict[str, str]) -> dict[str, str]:
    return headers | {"Idempotency-Key": f"capital-issuer-{uuid4().hex}"}


def test_exact_synthetic_capital_terms_remain_immutable_without_moving_money(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(finance_requests, "get_settings", application.get_settings)
    maker, maker_id = kyc_reviewer(
        pg_engine, role="branch_admin", organization_id=setup.branch_id, kind="branch"
    )
    with Session(pg_engine) as session:
        foundation_id = session.get_one(Organization, setup.branch_id).parent_id
        journals = session.scalar(select(func.count()).select_from(FinanceJournalBatch))
    assert foundation_id is not None
    approver, approver_id = kyc_reviewer(
        pg_engine, role="foundation_admin", organization_id=foundation_id, kind="foundation"
    )
    linked, linked_id = kyc_reviewer(
        pg_engine, role="foundation_admin", organization_id=foundation_id, kind="foundation"
    )
    cbo_admin, _ = kyc_reviewer(
        pg_engine, role="cbo_admin", organization_id=setup.cbo_id, kind="cbo"
    )
    assert maker_id is not None and linked_id is not None and approver_id is not None
    with Session(pg_engine) as session, session.begin():
        person = VerifiedPerson(verification_method="manual_photo_id")
        session.add(person)
        session.flush()
        for assignment in (maker_id, linked_id):
            actor_id = session.get_one(AdminAssignment, assignment).user_id
            session.add(IdentityPersonBinding(identity_id=actor_id, person_id=person.id))
    path = f"/api/v1/admin/finance/share-capital/issuers/{setup.branch_id}/terms"
    effective = datetime.now(UTC) + timedelta(days=1)
    draft = {
        "issuer_id": str(setup.branch_id),
        "class_code": "synthetic_member",
        "expected_version": 0,
        "issuer_classification": "documented_redeemable",
        "legal_document_id": str(uuid4()),
        "legal_document_sha256": "c" * 64,
        "issued_from": (effective - timedelta(days=30)).isoformat(),
        "effective_at": effective.isoformat(),
        "redemption_price_minor": "50000",
        "annual_redemption_units": 8,
        "minimum_retained_units": 1,
        "dividends_eligible": True,
    }
    stale_proof = setup.client.post(path, headers=_key(maker), json=draft)
    assert stale_proof.status_code == 403, stale_proof.text
    assert stale_proof.json()["error"]["code"] == "mfa_recent_proof_required"
    for headers in (maker, approver, linked, cbo_admin):
        _add_recent_totp_proof(pg_engine, headers)
    assert setup.client.post(path, headers=_key(cbo_admin), json=draft).status_code == 404
    denied = setup.client.post(
        path, headers=_key(maker), json=draft | {"issuer_id": str(setup.cbo_id)}
    )
    assert denied.status_code == 404, denied.text
    assert (
        setup.client.post(
            path,
            headers=_key(maker),
            json=draft | {"issuer_classification": "regulated_sacco"},
        ).status_code
        == 422
    )
    assert (
        setup.client.post(
            path, headers=_key(maker), json=draft | {"annual_redemption_units": None}
        ).status_code
        == 422
    )
    key = _key(maker)
    recorded = setup.client.post(path, headers=key, json=draft)
    assert recorded.status_code == 201, recorded.text
    receipt = recorded.json()
    assert (receipt["state"], receipt["unit_price_minor"], receipt["version"]) == (
        "draft",
        "50000",
        1,
    )
    replay = setup.client.post(path, headers=key, json=draft)
    assert replay.status_code == 201 and replay.json() == receipt, replay.text
    changed = setup.client.post(path, headers=key, json=draft | {"redemption_price_minor": "45000"})
    assert (
        changed.status_code == 409
        and changed.json()["error"]["code"] == "idempotency_payload_conflict"
    ), changed.text
    assert setup.client.post(path, headers=_key(maker), json=draft).status_code == 409

    terms_id = UUID(receipt["terms_id"])
    detail = f"{path}/{terms_id}"
    approval = {"terms_sha256": receipt["terms_sha256"]}
    assert setup.client.get(detail, headers=approver).json() == receipt
    assert setup.client.get(detail, headers=cbo_admin).status_code == 404
    assert setup.client.post(f"{detail}/approve", headers=maker, json=approval).status_code == 404
    linked_decision = setup.client.post(f"{detail}/approve", headers=linked, json=approval)
    assert linked_decision.status_code == 403, linked_decision.text
    assert linked_decision.json()["error"]["code"] == "capital_issuer_independent_approval_required"
    assert (
        setup.client.post(
            f"{detail}/approve", headers=approver, json={"terms_sha256": "0" * 64}
        ).status_code
        == 409
    )
    approved = setup.client.post(f"{detail}/approve", headers=approver, json=approval)
    assert approved.status_code == 200 and approved.json() == receipt | {"state": "approved"}, (
        approved.text
    )
    assert (
        setup.client.post(f"{detail}/approve", headers=approver, json=approval).json()
        == approved.json()
    )

    with Session(pg_engine) as session, session.begin():
        terms = session.get_one(FinanceShareCapitalIssuerTerms, terms_id)
        decision = session.get_one(FinanceShareCapitalIssuerApproval, terms_id)
        assert terms.recorded_assignment_id == maker_id and decision.assignment_id == approver_id
        assert session.scalar(select(func.count()).select_from(FinanceJournalBatch)) == journals
        assert (
            session.scalar(
                select(func.count())
                .select_from(AuditRecord)
                .where(
                    AuditRecord.action == CAPITAL_POLICY_APPROVAL_ACTION,
                    AuditRecord.resource_id == terms_id,
                )
            )
            == 1
        )
        for mutation in (
            "UPDATE uvse_finance_share_capital_issuer_terms SET minimum_retained_units = 0",
            "TRUNCATE uvse_finance_share_capital_issuer_approval CASCADE",
        ):
            with pytest.raises(DBAPIError, match="immutable"), session.begin_nested():
                session.execute(text(mutation))
