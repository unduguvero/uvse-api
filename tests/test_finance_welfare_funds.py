"""Exact-scope welfare proposals are private and create no financial effects."""

from datetime import UTC, datetime, timedelta, timezone
from secrets import token_urlsafe
from uuid import uuid4

import pytest
from sqlalchemy import Engine, text
from sqlalchemy.exc import DBAPIError
from test_finance_lending_api import _add_recent_totp_proof
from test_signup_http import Setup, _seed_contribution_client_member, kyc_reviewer
from test_signup_http import setup as setup


def _key(headers: dict[str, str]) -> dict[str, str]:
    return {**headers, "Idempotency-Key": token_urlsafe(24)}


@pytest.mark.postgres
def test_private_group_welfare_proposal_binds_exact_beneficiary_and_disclosed_terms(
    setup: Setup, pg_engine: Engine
) -> None:
    group, _ = kyc_reviewer(
        pg_engine, role="group_leader", organization_id=setup.group_id, kind="group"
    )
    branch, _ = kyc_reviewer(
        pg_engine, role="branch_admin", organization_id=setup.branch_id, kind="branch"
    )
    _, beneficiary_id, membership_id = _seed_contribution_client_member(
        setup, pg_engine, email="welfare-proposal-beneficiary@example.test", group_id=setup.group_id
    )
    _, outside_id, outside_membership = _seed_contribution_client_member(
        setup, pg_engine, email="welfare-proposal-outside@example.test"
    )
    end = datetime.now(UTC) + timedelta(days=7)
    path = f"/api/v1/admin/finance/groups/{setup.group_id}/welfare-fund-proposals"
    body = {
        "beneficiary_id": str(beneficiary_id),
        "beneficiary_membership_id": str(membership_id),
        "purpose": "bereavement",
        "target_minor": "920000",
        "closes_at": end.isoformat(),
        "allow_partial_before_target": True,
        "evidence_id": str(uuid4()),
        "evidence_sha256": "a" * 64,
    }
    assert setup.client.post(path, headers=_key(branch), json=body).status_code == 403
    without_proof = setup.client.post(path, headers=_key(group), json=body)
    assert without_proof.status_code == 403, without_proof.text
    assert without_proof.json()["error"]["code"] == "mfa_recent_proof_required"
    _add_recent_totp_proof(pg_engine, group)
    outside = setup.client.post(
        path,
        headers=_key(group),
        json={
            **body,
            "beneficiary_id": str(outside_id),
            "beneficiary_membership_id": str(outside_membership),
        },
    )
    assert outside.status_code == 409, outside.text
    assert outside.json()["error"]["code"] == "finance_welfare_beneficiary_unavailable"
    assert (
        setup.client.post(
            path,
            headers=_key(group),
            json={**body, "closes_at": (end - timedelta(days=8)).isoformat()},
        ).status_code
        == 422
    )

    headers = _key(group)
    proposed = setup.client.post(path, headers=headers, json=body)
    assert proposed.status_code == 201, proposed.text
    assert proposed.headers["cache-control"] == "no-store"
    evidence = proposed.json()
    assert evidence["state"] == "proposed"
    assert evidence["residual_handling"] == "case_specific_hold"
    assert evidence["group_id"] == str(setup.group_id)
    assert evidence["cbo_id"] == str(setup.cbo_id)
    assert evidence["branch_id"] == str(setup.branch_id)
    assert evidence["beneficiary_id"] == str(beneficiary_id)
    assert evidence["allow_partial_before_target"] is True
    assert datetime.fromisoformat(evidence["closes_at"]) == end
    alternate_time = end.astimezone(timezone(timedelta(hours=3))).isoformat()
    assert (
        setup.client.post(path, headers=headers, json={**body, "closes_at": alternate_time}).json()
        == evidence
    )
    changed = setup.client.post(path, headers=headers, json={**body, "target_minor": "920001"})
    assert (
        changed.status_code == 409
        and changed.json()["error"]["code"] == "idempotency_payload_conflict"
    )
    detail = f"{path}/{evidence['proposal_id']}"
    assert setup.client.get(detail, headers=group).json() == evidence
    _add_recent_totp_proof(pg_engine, branch)
    denied = setup.client.get(detail, headers=branch)
    assert denied.status_code == 403
    assert str(beneficiary_id) not in denied.text
    with pg_engine.connect() as connection:
        assert (
            connection.scalar(text("SELECT count(*) FROM uvse_finance_welfare_fund_proposal")) == 1
        )
        assert connection.scalar(text("SELECT count(*) FROM uvse_finance_journal_batch")) == 0
        assert connection.scalar(text("SELECT count(*) FROM uvse_finance_hold")) == 0
    with (
        pytest.raises(DBAPIError, match="Welfare fund proposal history is immutable"),
        pg_engine.begin() as connection,
    ):
        connection.execute(
            text(
                "UPDATE uvse_finance_welfare_fund_proposal SET target_minor = target_minor + 1 WHERE id = :id"
            ),
            {"id": evidence["proposal_id"]},
        )
