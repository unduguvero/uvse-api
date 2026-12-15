"""An issued lot remains in historical dividend snapshots after a later redemption."""

from uuid import uuid4

import pytest
from sqlalchemy import Engine, func, select
from sqlalchemy.orm import Session
from test_finance_group_penalty_waivers import group_waiver as group_waiver
from test_finance_mgr_recovery import RecoveryFixture
from test_finance_mgr_recovery import recovery_case as recovery_case
from test_finance_share_capital_issuer_terms import _key
from test_share_capital_redemption_funding import _funding_case
from test_share_capital_redemption_quotes import RedemptionFixture
from test_share_capital_redemption_quotes import issued_redemption_lot as issued_redemption_lot
from test_signup_http import Setup
from test_signup_http import setup as setup

from uvse_api.domains.finance.ledger.models import FinanceAccount
from uvse_api.domains.finance.merry_go_round.reversal import _require_debits_attributed


@pytest.mark.postgres
def test_paid_redemption_changes_dividend_ownership_only_from_settlement(
    setup: Setup,
    pg_engine: Engine,
    recovery_case: RecoveryFixture,
    issued_redemption_lot: RedemptionFixture,
) -> None:
    issue = issued_redemption_lot
    case = _funding_case(setup, pg_engine, recovery_case, issue, short_ttl=False)
    dividends = f"/api/v1/admin/finance/share-capital/issuers/{issue.custody_id}/dividends/preview"
    with pg_engine.connect() as connection:
        before = connection.execute(select(func.clock_timestamp())).scalar_one()
    body = {
        "declaration_id": str(uuid4()),
        "issuer_terms_id": str(issue.policy_id),
        "record_at": before.isoformat(),
        "gross_budget_minor": "101",
    }
    original = setup.client.post(dividends, headers=issue.branch, json=body)
    assert original.status_code == 200, original.text
    assert len(original.json()["items"]) == 1
    owned = original.json()["items"][0]
    assert owned["member_id"] == str(recovery_case.actor[1])
    assert owned["paid_up_units"] == 4

    prepared = setup.client.post(case.path, headers=_key(case.funder), json=case.request)
    assert prepared.status_code == 201, prepared.text
    exact = {"request_sha256": prepared.json()["request_sha256"]}
    approval = exact | {"decision": "approved", "confirm_reserves_and_obligations": True}
    for stage, admin in (("branch", issue.branch), ("foundation", issue.foundation)):
        case.inspect_evidence(setup, admin)
        reviewed = setup.client.post(
            f"{case.path}/review/{stage}", headers=_key(admin), json=approval
        )
        assert reviewed.status_code == 200, reviewed.text
    paid = setup.client.post(f"{case.path}/settle", headers=_key(issue.foundation), json=exact)
    assert paid.status_code == 200 and paid.json()["state"] == "settled", paid.text
    with Session(pg_engine) as session:
        capital_id = session.scalars(
            select(FinanceAccount.id).where(
                FinanceAccount.code
                == f"finance:mgr:share:{issue.custody_id}:{recovery_case.actor[1]}"
            )
        ).one()
        _require_debits_attributed(session, {capital_id}, set(), "unencumbered_balance_unproved")

    historical = setup.client.post(dividends, headers=issue.branch, json=body)
    assert historical.status_code == 200 and historical.json() == original.json(), historical.text
    with pg_engine.connect() as connection:
        after = connection.execute(select(func.clock_timestamp())).scalar_one()
    remaining = setup.client.post(
        dividends, headers=issue.branch, json=body | {"record_at": after.isoformat()}
    )
    assert remaining.status_code == 200, remaining.text
    assert remaining.json()["items"] == [owned | {"paid_up_units": 2}]
    assert remaining.json()["snapshot_sha256"] != original.json()["snapshot_sha256"]
