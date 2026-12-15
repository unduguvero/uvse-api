"""Review exact private dividend terms and discover paid member receipts."""

from datetime import UTC, datetime, timedelta
from typing import Literal
from uuid import uuid4

import pytest
from capital_case_evidence_helpers import (
    evidence_path,
    inspect_dividend_sources,
    upload_dividend_sources,
)
from conftest import migrate, migration_config
from sqlalchemy import Engine, func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from test_finance_group_penalty_waivers import GroupFixture
from test_finance_group_penalty_waivers import group_waiver as group_waiver
from test_finance_mgr_recovery import RecoveryFixture
from test_finance_mgr_recovery import recovery_case as recovery_case
from test_finance_share_capital_issuer_terms import _key
from test_share_capital_redemption_funding import _funding_case
from test_share_capital_redemption_quotes import RedemptionFixture
from test_share_capital_redemption_quotes import issued_redemption_lot as issued_redemption_lot
from test_signup_http import Setup
from test_signup_http import setup as setup

from alembic import command
from uvse_api.api.journeys import (
    finance_share_capital_dividend_declarations,
    finance_share_capital_dividend_settlement,
)
from uvse_api.domains.finance.share_capital.dividend_settlement_models import (
    FinanceShareCapitalDividendFunding,
    FinanceShareCapitalDividendPayment,
)
from uvse_api.domains.organizations.models import Organization
from uvse_api.integrations.private_storage.cipher import MAX_DOCUMENT_BYTES

pytestmark = pytest.mark.postgres


def test_scoped_dividend_review_and_owner_receipt_discovery(
    setup: Setup,
    pg_engine: Engine,
    group_waiver: GroupFixture,
    recovery_case: RecoveryFixture,
    issued_redemption_lot: RedemptionFixture,
) -> None:
    issue = issued_redemption_lot
    treasury = _funding_case(setup, pg_engine, recovery_case, issue, short_ttl=False)
    issuer_path = f"/api/v1/admin/finance/share-capital/issuers/{issue.custody_id}"
    preview_path = f"{issuer_path}/dividends/preview"
    declarations_path = f"{issuer_path}/dividends/declarations"
    with pg_engine.connect() as connection:
        record_at = connection.execute(select(func.clock_timestamp())).scalar_one()
    assert isinstance(record_at, datetime)
    options_path = f"{issuer_path}/dividends/options"
    record_query = {"record_at": record_at.isoformat(), "limit": 1}
    options = setup.client.get(options_path, headers=issue.branch, params=record_query)
    assert options.status_code == 200, options.text
    assert options.headers["cache-control"] == "no-store"
    assert options.json()["next_after"] is None
    assert [
        (item["issuer_terms_id"], item["source_wallet_id"]) for item in options.json()["items"]
    ] == [(str(issue.policy_id), str(treasury.treasury_id))]
    assert (
        setup.client.get(
            options_path,
            headers=issue.branch,
            params={**record_query, "after": str(uuid4())},
        ).status_code
        == 422
    )
    assert (
        setup.client.get(options_path, headers=issue.foundation, params=record_query).status_code
        == 404
    )
    preview_request = {
        "declaration_id": str(uuid4()),
        "issuer_terms_id": str(issue.policy_id),
        "record_at": record_at.isoformat(),
        "gross_budget_minor": "101",
    }
    preview_response = setup.client.post(preview_path, headers=issue.branch, json=preview_request)
    assert preview_response.status_code == 200, preview_response.text
    preview = preview_response.json()
    assert len(preview["items"]) == 1
    entitlement = preview["items"][0]
    assert entitlement["member_id"] == str(recovery_case.actor[1])
    accounts_path = evidence_path(
        issue.custody_id, preview_request["declaration_id"], "dividend_accounts"
    )
    upload_headers = issue.branch | {"Content-Type": "application/pdf"}
    upload_params = {"issuer_terms_id": str(issue.policy_id)}
    oversized = setup.client.post(
        accounts_path,
        headers=upload_headers,
        params=upload_params,
        content=b"x" * (MAX_DOCUMENT_BYTES + 1),
    )
    assert oversized.status_code == 413, oversized.text
    assert oversized.json()["error"]["code"] == "capital_case_evidence_too_large"
    malformed = setup.client.post(
        accounts_path, headers=upload_headers, params=upload_params, content=b"not a PDF"
    )
    assert malformed.status_code == 422, malformed.text
    assert malformed.json()["error"]["code"] == "capital_case_evidence_invalid"

    record_day = record_at.astimezone(UTC).date()
    declaration = (
        preview_request
        | upload_dividend_sources(
            setup,
            issue.branch,
            issue.custody_id,
            issue.policy_id,
            preview_request["declaration_id"],
        )
        | {
            "snapshot_sha256": preview["snapshot_sha256"],
            "source_wallet_id": str(treasury.treasury_id),
            "period_starts_on": (record_day - timedelta(days=365)).isoformat(),
            "period_ends_on": (record_day - timedelta(days=1)).isoformat(),
            "payment_expires_at": (record_at + timedelta(days=2)).isoformat(),
            "distributable_surplus_minor": "200",
            "issuer_reserve_floor_minor": "10",
            "withholding_by_entitlement": {entitlement["entitlement_id"]: "13"},
        }
    )
    draft_key = _key(issue.branch)
    wrong_purpose = setup.client.post(
        declarations_path,
        headers=draft_key,
        json=declaration
        | {
            "accounts_evidence_id": declaration["resolution_evidence_id"],
            "accounts_sha256": declaration["resolution_sha256"],
        },
    )
    assert wrong_purpose.status_code == 409, wrong_purpose.text
    assert wrong_purpose.json()["error"]["code"] == "capital_case_evidence_unavailable"
    created = setup.client.post(declarations_path, headers=draft_key, json=declaration)
    assert created.status_code == 201, created.text
    branch_queue = setup.client.get(f"{declarations_path}?limit=1", headers=issue.branch)
    assert branch_queue.status_code == 200, branch_queue.text
    assert branch_queue.headers["cache-control"] == "no-store"
    assert branch_queue.json()["next_after"] is None
    queued = branch_queue.json()["items"]
    assert len(queued) == 1
    assert queued[0] == {
        "declaration_id": preview_request["declaration_id"],
        "declaration_sha256": created.json()["declaration_sha256"],
        "issuer_terms_id": str(issue.policy_id),
        "gross_budget_minor": "101",
        "total_withholding_minor": "13",
        "entitled_members": 1,
        "record_at": queued[0]["record_at"],
        "payment_expires_at": queued[0]["payment_expires_at"],
        "funding_state": "awaiting_funding",
        "can_fund": False,
        "can_pay": False,
    }
    assert datetime.fromisoformat(queued[0]["record_at"]) == datetime.fromisoformat(
        declaration["record_at"]
    )
    assert datetime.fromisoformat(queued[0]["payment_expires_at"]) == datetime.fromisoformat(
        declaration["payment_expires_at"]
    )
    foundation_queue = setup.client.get(f"{declarations_path}?limit=1", headers=issue.foundation)
    assert foundation_queue.status_code == 200, foundation_queue.text
    assert foundation_queue.json()["items"][0]["can_fund"] is True
    assert foundation_queue.json()["items"][0]["can_pay"] is False
    assert setup.client.get(
        f"{declarations_path}?after={preview_request['declaration_id']}",
        headers=issue.foundation,
    ).json() == {"items": [], "next_after": None}
    assert setup.client.get(declarations_path, headers=recovery_case.actor[0]).status_code == 401
    with Session(pg_engine) as session, session.begin():
        foreign_foundation = Organization(kind="foundation", name="Foreign dividend foundation")
        session.add(foreign_foundation)
        session.flush()
        foreign_branch = Organization(
            kind="branch",
            name="Foreign dividend branch",
            parent_id=foreign_foundation.id,
            parent_kind="foundation",
        )
        session.add(foreign_branch)
        session.flush()
        foreign_branch_id = foreign_branch.id
    foreign_queue = setup.client.get(
        f"/api/v1/admin/finance/share-capital/issuers/{foreign_branch_id}/dividends/declarations",
        headers=issue.foundation,
    )
    assert foreign_queue.status_code == 404, foreign_queue.text
    detail_path = f"{declarations_path}/{preview_request['declaration_id']}"
    review = setup.client.get(f"{detail_path}?limit=1", headers=issue.foundation)
    assert review.status_code == 200, review.text
    assert review.headers["cache-control"] == "no-store"
    reviewed = review.json()
    reviewed_fields = {
        "period_starts_on": reviewed["period_starts_on"],
        "period_ends_on": reviewed["period_ends_on"],
        "accounts_evidence_id": reviewed["accounts_evidence_id"],
        "accounts_sha256": reviewed["accounts_sha256"],
        "resolution_evidence_id": reviewed["resolution_evidence_id"],
        "resolution_sha256": reviewed["resolution_sha256"],
        "withholding_evidence_id": reviewed["withholding_evidence_id"],
        "withholding_sha256": reviewed["withholding_sha256"],
        "issuer_reserve_floor_minor": reviewed["issuer_reserve_floor_minor"],
        "distributable_surplus_minor": reviewed["distributable_surplus_minor"],
    }
    declared_fields = {
        "period_starts_on": declaration["period_starts_on"],
        "period_ends_on": declaration["period_ends_on"],
        "accounts_evidence_id": declaration["accounts_evidence_id"],
        "accounts_sha256": declaration["accounts_sha256"],
        "resolution_evidence_id": declaration["resolution_evidence_id"],
        "resolution_sha256": declaration["resolution_sha256"],
        "withholding_evidence_id": declaration["withholding_evidence_id"],
        "withholding_sha256": declaration["withholding_sha256"],
        "issuer_reserve_floor_minor": declaration["issuer_reserve_floor_minor"],
        "distributable_surplus_minor": declaration["distributable_surplus_minor"],
    }
    assert reviewed_fields == declared_fields
    assert datetime.fromisoformat(
        reviewed["record_at"].replace("Z", "+00:00")
    ) == datetime.fromisoformat(declaration["record_at"])
    assert datetime.fromisoformat(
        reviewed["payment_expires_at"].replace("Z", "+00:00")
    ) == datetime.fromisoformat(declaration["payment_expires_at"])
    assert reviewed["items"] == [
        {
            "entitlement_id": entitlement["entitlement_id"],
            "member_id": str(recovery_case.actor[1]),
            "paid_up_units": 4,
            "gross_minor": "101",
            "withholding_minor": "13",
            "net_minor": "88",
            "paid_at": None,
        }
    ]
    assert reviewed["next_after"] is None
    assert setup.client.get(detail_path, headers=recovery_case.actor[0]).status_code == 401

    approval = {"declaration_sha256": created.json()["declaration_sha256"]}
    premature = setup.client.post(
        f"{detail_path}/approve-funding",
        headers=_key(issue.foundation),
        json=approval,
    )
    assert premature.status_code == 409, premature.text
    assert premature.json()["error"]["code"] == "capital_case_evidence_review_required"
    evidence = evidence_path(
        issue.custody_id, preview_request["declaration_id"], "dividend_accounts"
    )
    catalogue = setup.client.get(
        evidence, headers=issue.foundation, params={"issuer_terms_id": str(issue.policy_id)}
    )
    assert catalogue.status_code == 200, catalogue.text
    assert catalogue.json()["next_after"] is None
    document = catalogue.json()["items"][0]
    assert set(document) == {
        "evidence_id",
        "evidence_sha256",
        "issuer_terms_id",
        "purpose",
        "media_type",
        "byte_size",
        "page_count",
        "uploaded_at",
    }
    assert document["page_count"] == 2 and document["media_type"] == "application/pdf"
    assert document["evidence_id"] == declaration["accounts_evidence_id"]
    inspect_dividend_sources(
        setup,
        issue.foundation,
        issue.custody_id,
        issue.policy_id,
        preview_request["declaration_id"],
        declaration,
    )
    funded = setup.client.post(
        f"{detail_path}/approve-funding",
        headers=_key(issue.foundation),
        json=approval,
    )
    assert funded.status_code == 200, funded.text
    assert (
        setup.client.get(declarations_path, headers=issue.foundation).json()["items"][0][
            "funding_state"
        ]
        == "funded"
    )
    assert (
        setup.client.get(declarations_path, headers=issue.foundation).json()["items"][0]["can_pay"]
        is True
    )
    paid = setup.client.post(
        f"{detail_path}/entitlements/{entitlement['entitlement_id']}/pay",
        headers=_key(issue.foundation),
        json=approval,
    )
    assert paid.status_code == 200, paid.text
    reviewed_after_payment = setup.client.get(detail_path, headers=issue.foundation)
    assert reviewed_after_payment.status_code == 200, reviewed_after_payment.text
    assert reviewed_after_payment.json()["items"][0]["paid_at"] == paid.json()["paid_at"]
    paid_queue = setup.client.get(declarations_path, headers=issue.foundation)
    assert paid_queue.status_code == 200, paid_queue.text
    assert paid_queue.json()["items"][0]["can_pay"] is False
    receipt_path = "/api/v1/client/finance/share-capital/dividends/receipts"
    receipt_list = setup.client.get(f"{receipt_path}?limit=1", headers=recovery_case.actor[0])
    assert receipt_list.status_code == 200, receipt_list.text
    assert receipt_list.headers["cache-control"] == "no-store"
    assert receipt_list.json() == {"items": [paid.json()], "next_after": None}
    assert setup.client.get(
        f"{receipt_path}?after={entitlement['entitlement_id']}",
        headers=recovery_case.actor[0],
    ).json() == {"items": [], "next_after": None}
    assert setup.client.get(receipt_path, headers=recovery_case.other[0]).json() == {
        "items": [],
        "next_after": None,
    }


@pytest.mark.parametrize("legacy_phase", ["draft", "funded", "paid"])
def test_rollback_retains_private_evidence_guards_for_open_legacy_dividends(
    setup: Setup,
    pg_engine: Engine,
    monkeypatch: pytest.MonkeyPatch,
    recovery_case: RecoveryFixture,
    issued_redemption_lot: RedemptionFixture,
    legacy_phase: Literal["draft", "funded", "paid"],
) -> None:
    config = migration_config()
    with pg_engine.begin() as connection:
        config.attributes["connection"] = connection
        command.downgrade(config, "0168_collective_residual_gates")

    issue = issued_redemption_lot
    issuer_path = f"/api/v1/admin/finance/share-capital/issuers/{issue.custody_id}"
    declarations_path = f"{issuer_path}/dividends/declarations"
    declaration_id = uuid4()
    detail_path = f"{declarations_path}/{declaration_id}"
    old_receipt = None
    with monkeypatch.context() as legacy:
        legacy.setattr(
            "test_share_capital_redemption_funding.upload_source",
            lambda *_args: ("", {"evidence_id": str(uuid4()), "evidence_sha256": "d" * 64}),
        )
        legacy.setattr(
            finance_share_capital_dividend_declarations,
            "require_bound_material",
            lambda *_args: None,
        )
        legacy.setattr(
            finance_share_capital_dividend_settlement, "require_bound_material", lambda *_args: None
        )
        legacy.setattr(
            finance_share_capital_dividend_settlement,
            "require_review_delivery",
            lambda *_args: None,
        )
        treasury = _funding_case(setup, pg_engine, recovery_case, issue, short_ttl=False)
        with pg_engine.connect() as connection:
            record_at = connection.execute(select(func.clock_timestamp())).scalar_one()
        assert isinstance(record_at, datetime)
        record_day = record_at.astimezone(UTC).date()
        preview_request = {
            "declaration_id": str(declaration_id),
            "issuer_terms_id": str(issue.policy_id),
            "record_at": record_at.isoformat(),
            "gross_budget_minor": "101",
        }
        preview = setup.client.post(
            f"{issuer_path}/dividends/preview", headers=issue.branch, json=preview_request
        )
        assert preview.status_code == 200, preview.text
        entitlement = preview.json()["items"][0]["entitlement_id"]
        created = setup.client.post(
            declarations_path,
            headers=_key(issue.branch),
            json=preview_request
            | {
                "snapshot_sha256": preview.json()["snapshot_sha256"],
                "source_wallet_id": str(treasury.treasury_id),
                "period_starts_on": (record_day - timedelta(days=365)).isoformat(),
                "period_ends_on": (record_day - timedelta(days=1)).isoformat(),
                "payment_expires_at": (record_at + timedelta(days=2)).isoformat(),
                "distributable_surplus_minor": "200",
                "issuer_reserve_floor_minor": "10",
                "withholding_by_entitlement": {entitlement: "13"},
                "accounts_evidence_id": str(uuid4()),
                "accounts_sha256": "a" * 64,
                "resolution_evidence_id": str(uuid4()),
                "resolution_sha256": "b" * 64,
                "withholding_evidence_id": str(uuid4()),
                "withholding_sha256": "c" * 64,
            },
        )
        assert created.status_code == 201, created.text
        approval = {"declaration_sha256": created.json()["declaration_sha256"]}
        funding_path = f"{detail_path}/approve-funding"
        payment_path = f"{detail_path}/entitlements/{entitlement}/pay"
        funding_key = _key(issue.foundation)
        payment_key = _key(issue.foundation)
        if legacy_phase != "draft":
            funded = setup.client.post(funding_path, headers=funding_key, json=approval)
            assert funded.status_code == 200, funded.text
        if legacy_phase == "paid":
            old_receipt = setup.client.post(payment_path, headers=payment_key, json=approval)
            assert old_receipt.status_code == 200, old_receipt.text

    migrate(pg_engine)
    if legacy_phase == "paid":
        receipt = setup.client.post(payment_path, headers=payment_key, json=approval)
        assert old_receipt is not None
        assert receipt.json() == old_receipt.json()
        with pg_engine.begin() as connection:
            config.attributes["connection"] = connection
            command.downgrade(config, "0168_collective_residual_gates")
        return

    action_path = funding_path if legacy_phase == "draft" else payment_path
    action_key = funding_key if legacy_phase == "draft" else payment_key
    blocked = setup.client.post(action_path, headers=action_key, json=approval)
    assert blocked.status_code == 409, blocked.text
    assert blocked.json()["error"]["code"] == "capital_case_evidence_unavailable"
    with (
        pytest.raises(IntegrityError, match="Unresolved legacy dividend payments"),
        pg_engine.begin() as connection,
    ):
        config.attributes["connection"] = connection
        command.downgrade(config, "0168_collective_residual_gates")
    with Session(pg_engine) as session:
        assert (session.get(FinanceShareCapitalDividendFunding, declaration_id) is not None) == (
            legacy_phase == "funded"
        )
        assert (
            session.scalar(select(func.count()).select_from(FinanceShareCapitalDividendPayment))
            == 0
        )
