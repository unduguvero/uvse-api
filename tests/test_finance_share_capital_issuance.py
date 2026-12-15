"""A full paid-up purchase becomes issued only after independent register proof."""

from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from sqlalchemy import Engine, func, select, text
from sqlalchemy.orm import Session
from test_finance_group_penalty_waivers import group_waiver as group_waiver
from test_finance_lending_api import _add_recent_totp_proof
from test_finance_mgr_recovery import RecoveryFixture
from test_finance_mgr_recovery import recovery_case as recovery_case
from test_finance_share_capital_issuer_terms import _key
from test_signup_http import Setup, _fund_synthetic_personal_wallet, kyc_reviewer
from test_signup_http import setup as setup

from uvse_api.api.journeys import application, finance_requests
from uvse_api.domains.finance.ledger.models import FinanceJournalBatch
from uvse_api.domains.finance.share_capital.dividend_models import (
    FinanceShareCapitalDividendEntitlement,
)
from uvse_api.domains.finance.wallets.service import ensure_organization_wallet
from uvse_api.domains.organizations.models import Organization
from uvse_api.domains.organizations.service import SqlOrganizationAuthority

pytestmark = pytest.mark.postgres


def test_confirmed_share_issuance_is_exact_private_and_replaces_only_unconfirmed_evidence(
    setup: Setup, pg_engine: Engine, recovery_case: RecoveryFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(finance_requests, "get_settings", application.get_settings)
    branch = setup.branch_id
    with Session(pg_engine) as session, session.begin():
        foundation = session.get_one(Organization, branch).parent_id
        _fund_synthetic_personal_wallet(
            session, identity_id=recovery_case.actor[1], amount_minor=100_000
        )
    assert foundation is not None
    maker, _ = kyc_reviewer(pg_engine, role="branch_admin", organization_id=branch, kind="branch")
    reviewer, _ = kyc_reviewer(
        pg_engine, role="foundation_admin", organization_id=foundation, kind="foundation"
    )
    member = recovery_case.actor[0]
    for headers in (maker, reviewer):
        _add_recent_totp_proof(pg_engine, headers)
    bought = setup.client.post(
        "/api/v1/client/finance/share-capital/purchases",
        headers=_key(member),
        json={"units": 2, "wallet_pin": "123456"},
    )
    assert bought.status_code == 201, bought.text
    purchase = bought.json()["purchase_id"]

    effective = datetime.now(UTC) + timedelta(seconds=15)
    path = f"/api/v1/admin/finance/share-capital/issuers/{branch}"
    draft = setup.client.post(
        f"{path}/terms",
        headers=_key(maker),
        json={
            "issuer_id": str(foundation),
            "class_code": "synthetic_paid_up",
            "expected_version": 0,
            "issuer_classification": "documented_redeemable",
            "legal_document_id": str(uuid4()),
            "legal_document_sha256": "a" * 64,
            "issued_from": (effective - timedelta(days=1)).isoformat(),
            "effective_at": effective.isoformat(),
            "redemption_price_minor": "50000",
            "annual_redemption_units": 5,
            "dividends_eligible": True,
        },
    )
    assert draft.status_code == 201, draft.text
    terms = draft.json()
    approved = setup.client.post(
        f"{path}/terms/{terms['terms_id']}/approve",
        headers=reviewer,
        json={"terms_sha256": terms["terms_sha256"]},
    )
    assert approved.status_code == 200, approved.text
    with pg_engine.begin() as connection:
        connection.execute(
            text(
                "SELECT pg_sleep(greatest(0, extract(epoch FROM (:effective - clock_timestamp()))))"
            ),
            {"effective": effective},
        )
        issue_clock = connection.scalar(select(func.clock_timestamp()))
        assert isinstance(issue_clock, datetime)
        issue_time = issue_clock.isoformat()
        journal_count = connection.scalar(select(func.count()).select_from(FinanceJournalBatch))

    endpoint = f"{path}/issuances/{purchase}"
    owner_history = "/api/v1/client/finance/share-capital/issuances"
    original = {
        "expected_revision": 0,
        "issuer_terms_id": terms["terms_id"],
        "register_evidence_id": str(uuid4()),
        "register_evidence_sha256": "b" * 64,
        "issued_at": issue_time,
    }
    first = setup.client.post(endpoint, headers=maker, json=original)
    assert first.status_code == 201 and first.json()["state"] == "proposed", first.text
    assert setup.client.get(owner_history, headers=member).json()["items"] == []
    repeat = setup.client.post(endpoint, headers=maker, json=original)
    assert repeat.status_code == 201 and repeat.json() == first.json(), repeat.text
    change = original | {"expected_revision": 1, "register_evidence_sha256": "d" * 64}
    replaced = setup.client.post(endpoint, headers=maker, json=change)
    assert replaced.status_code == 201, replaced.text
    assert replaced.json()["proposal_revision"] == 2
    assert replaced.json()["terms_sha256"] != first.json()["terms_sha256"]
    wrong = setup.client.post(
        f"{endpoint}/confirm",
        headers=reviewer,
        json={"terms_sha256": first.json()["terms_sha256"]},
    )
    assert wrong.status_code == 409, wrong.text

    current = {"terms_sha256": replaced.json()["terms_sha256"]}
    assert setup.client.post(f"{endpoint}/confirm", headers=maker, json=current).status_code == 404
    confirmed = setup.client.post(f"{endpoint}/confirm", headers=reviewer, json=current)
    assert confirmed.status_code == 200, confirmed.text
    detail = confirmed.json()
    assert (detail["state"], detail["issued_units"], detail["paid_up_minor"]) == (
        "confirmed",
        2,
        "100000",
    )
    assert setup.client.post(f"{endpoint}/confirm", headers=reviewer, json=current).json() == detail
    conflict = setup.client.post(endpoint, headers=maker, json=change | {"expected_revision": 2})
    assert conflict.status_code == 409, conflict.text
    assert setup.client.get(owner_history, headers=member).json() == {
        "items": [detail],
        "next_after": None,
    }
    assert setup.client.get(owner_history, headers=recovery_case.other[0]).json()["items"] == []
    preview_path = f"{path}/dividends/preview"
    preview_body = {
        "declaration_id": str(uuid4()),
        "issuer_terms_id": terms["terms_id"],
        "record_at": datetime.now(UTC).isoformat(),
        "gross_budget_minor": "101",
    }
    preview = setup.client.post(preview_path, headers=maker, json=preview_body)
    assert preview.status_code == 200, preview.text
    items = preview.json()["items"]
    assert len(items) == 1 and items[0]["gross_minor"] == "101"
    assert items[0]["paid_up_units"] == 2 and items[0]["member_id"] == str(recovery_case.actor[1])
    assert (
        setup.client.post(preview_path, headers=reviewer, json=preview_body).json()
        == preview.json()
    )
    assert setup.client.post(preview_path, headers=member, json=preview_body).status_code == 401
    with Session(pg_engine) as session, session.begin():
        authority = SqlOrganizationAuthority(session)
        issuer_scope = authority.scope(foundation)
        custody_scope = authority.scope(branch)
        assert issuer_scope is not None and custody_scope is not None
        issuer_wallet_id = ensure_organization_wallet(session, scope=issuer_scope).id
        wrong_wallet_id = ensure_organization_wallet(session, scope=custody_scope).id
    record_date = datetime.now(UTC).date()
    draft_path = f"{path}/dividends/declarations"
    declaration = preview_body | {
        "snapshot_sha256": preview.json()["snapshot_sha256"],
        "source_wallet_id": str(issuer_wallet_id),
        "period_starts_on": (record_date - timedelta(days=365)).isoformat(),
        "period_ends_on": (record_date - timedelta(days=1)).isoformat(),
        "payment_expires_at": (datetime.now(UTC) + timedelta(days=10)).isoformat(),
        "accounts_evidence_id": str(uuid4()),
        "accounts_sha256": "1" * 64,
        "resolution_evidence_id": str(uuid4()),
        "resolution_sha256": "2" * 64,
        "withholding_evidence_id": str(uuid4()),
        "withholding_sha256": "3" * 64,
        "distributable_surplus_minor": "200",
        "issuer_reserve_floor_minor": "10",
        "withholding_by_entitlement": {items[0]["entitlement_id"]: "13"},
    }
    rejected = setup.client.post(
        draft_path,
        headers=_key(maker),
        json=declaration | {"source_wallet_id": str(wrong_wallet_id)},
    )
    assert rejected.status_code == 409, rejected.text
    assert rejected.json()["error"]["code"] == "capital_dividend_issuer_wallet_required"
    key = _key(maker)
    proposed = setup.client.post(draft_path, headers=key, json=declaration)
    assert proposed.status_code == 201, proposed.text
    assert proposed.json()["gross_budget_minor"] == "101"
    assert proposed.json()["total_withholding_minor"] == "13"
    assert setup.client.post(draft_path, headers=key, json=declaration).json() == proposed.json()
    view_path = f"{draft_path}/{preview_body['declaration_id']}"
    assert setup.client.get(view_path, headers=reviewer).json() == proposed.json()
    with Session(pg_engine) as session:
        assert (
            session.scalar(select(func.count()).select_from(FinanceJournalBatch)) == journal_count
        )
        entitlement = session.scalars(select(FinanceShareCapitalDividendEntitlement)).one()
        assert entitlement.gross_minor == 101 and entitlement.withholding_minor == 13
