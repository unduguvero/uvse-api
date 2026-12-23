"""Exact-scope welfare proposals are private and create no financial effects."""

import json
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta, timezone
from hashlib import sha256
from io import BytesIO
from secrets import token_urlsafe
from uuid import UUID, uuid4

import pytest
from conftest import migration_config
from PIL import Image
from sqlalchemy import Engine, func, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session
from test_finance_lending_api import _add_recent_totp_proof
from test_signup_http import Setup, _seed_contribution_client_member, kyc_reviewer
from test_signup_http import setup as setup

from alembic import command
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.ledger.service import ensure_account
from uvse_api.domains.finance.welfare.custody import welfare_fund_ledger_code
from uvse_api.domains.finance.welfare.models import WelfareFund, WelfareFundProposal
from uvse_api.domains.organizations.models import AdminAssignment


def _key(headers: dict[str, str]) -> dict[str, str]:
    return {**headers, "Idempotency-Key": token_urlsafe(24)}


def proposal_with_evidence(
    setup: Setup, path: str, leader: dict[str, str], terms: dict[str, str | bool]
) -> dict[str, str | bool]:
    image = BytesIO()
    Image.new("RGB", (2, 2), "white").save(image, format="PNG")
    uploaded = setup.client.post(
        f"{path}/evidence",
        headers={
            **_key(leader),
            "Content-Type": "image/png",
            "X-UVSE-Welfare-Proposal": json.dumps(terms, separators=(",", ":")),
        },
        content=image.getvalue(),
    )
    assert uploaded.status_code == 201, uploaded.text
    assert uploaded.headers["Cache-Control"] == "no-store"
    return {
        **terms,
        "evidence_id": uploaded.json()["evidence_id"],
        "evidence_sha256": uploaded.json()["evidence_sha256"],
    }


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
    terms: dict[str, str | bool] = {
        "beneficiary_id": str(beneficiary_id),
        "beneficiary_membership_id": str(membership_id),
        "purpose": "bereavement",
        "target_minor": "920000",
        "closes_at": end.isoformat(),
        "allow_partial_before_target": True,
    }
    body = {
        **terms,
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

    unverified = setup.client.post(path, headers=_key(group), json=body)
    assert unverified.status_code == 409
    assert unverified.json()["error"]["code"] == "finance_welfare_proposal_evidence_required"
    roster = setup.client.get(f"{path}/beneficiaries", headers=group)
    assert roster.status_code == 200
    assert roster.headers["cache-control"] == "no-store"
    assert [
        (item["beneficiary_id"], item["beneficiary_membership_id"])
        for item in roster.json()["items"]
    ] == [
        (str(beneficiary_id), str(membership_id)),
    ]
    assert (
        setup.client.get(
            f"{path}/beneficiaries", params={"cursor": str(outside_membership)}, headers=group
        ).status_code
        == 422
    )
    upload_path = f"{path}/evidence"
    private_marker = "synthetic-invalid-private-term"
    invalid_headers = (
        "{" + private_marker,
        json.dumps({**terms, "allow_partial_before_target": private_marker}),
        json.dumps({**terms, "allow_partial_before_target": "true"}),
        "x" * 1025 + private_marker,
    )
    for raw_terms in invalid_headers:
        rejected = setup.client.post(
            upload_path,
            headers={
                **_key(group),
                "Content-Type": "image/png",
                "X-UVSE-Welfare-Proposal": raw_terms,
            },
            content=b"invalid-discarded-image",
        )
        assert rejected.status_code == 422
        assert rejected.headers["cache-control"] == "no-store"
        assert private_marker not in rejected.text
    assert (
        setup.client.post(
            upload_path,
            headers={
                **_key(group),
                "Content-Type": "image/png",
                "X-UVSE-Welfare-Proposal": json.dumps(terms),
            },
            params={"unexpected": "reject-terms-in-query"},
            content=b"invalid-discarded-image",
        ).status_code
        == 422
    )
    first_image = BytesIO()
    Image.new("RGB", (2, 2), "white").save(first_image, format="PNG")
    second_image = BytesIO()
    Image.new("RGB", (2, 2), "blue").save(second_image, format="PNG")
    upload_headers = {
        **_key(group),
        "Content-Type": "image/png",
        "X-UVSE-Welfare-Proposal": json.dumps(terms, separators=(",", ":")),
    }
    with ThreadPoolExecutor(max_workers=2) as executor:
        attempts = list(
            executor.map(
                lambda _attempt: setup.client.post(
                    upload_path, headers=upload_headers, content=first_image.getvalue()
                ),
                range(2),
            )
        )
    assert all(result.status_code == 201 for result in attempts)
    assert attempts[0].json() == attempts[1].json()
    conflict = setup.client.post(
        upload_path, headers=upload_headers, content=second_image.getvalue()
    )
    assert conflict.status_code == 409
    assert conflict.json()["error"]["code"] == "idempotency_payload_conflict"
    altered = setup.client.post(
        upload_path,
        headers={
            **upload_headers,
            "X-UVSE-Welfare-Proposal": json.dumps({**terms, "target_minor": "920001"}),
        },
        content=first_image.getvalue(),
    )
    assert altered.status_code == 409
    assert altered.json()["error"]["code"] == "idempotency_payload_conflict"
    body = {
        **terms,
        "evidence_id": attempts[0].json()["evidence_id"],
        "evidence_sha256": attempts[0].json()["evidence_sha256"],
    }
    assert (
        setup.client.post(
            path, headers=_key(group), json={**body, "target_minor": "920001"}
        ).status_code
        == 409
    )
    assert (
        setup.client.post(
            path, headers=_key(group), json={**body, "allow_residual_beneficiary_payout": True}
        ).status_code
        == 409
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
    uploaded = setup.client.get(f"{detail}/evidence", headers=group)
    assert uploaded.status_code == 200
    assert uploaded.headers["cache-control"] == "no-store"
    assert uploaded.headers["content-type"] == "image/png"
    assert uploaded.content.startswith(b"\x89PNG")
    _add_recent_totp_proof(pg_engine, branch)
    assert setup.client.get(f"{path}/beneficiaries", headers=branch).status_code == 403
    assert setup.client.get(f"{detail}/evidence", headers=branch).status_code == 403
    other_group_leader, _ = kyc_reviewer(
        pg_engine, role="group_leader", organization_id=setup.group_id, kind="group"
    )
    _add_recent_totp_proof(pg_engine, other_group_leader)
    assert setup.client.get(f"{detail}/evidence", headers=other_group_leader).status_code == 404
    assert setup.client.post(path, headers=_key(group), json=body).status_code == 409

    denied = setup.client.get(detail, headers=branch)
    assert denied.status_code == 403
    assert str(beneficiary_id) not in denied.text
    with pg_engine.connect() as connection:
        assert (
            connection.scalar(text("SELECT count(*) FROM uvse_finance_welfare_fund_proposal")) == 1
        )
        assert (
            connection.scalar(text("SELECT count(*) FROM uvse_finance_welfare_proposal_evidence"))
            == 1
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


@pytest.mark.postgres
def test_welfare_proposal_upload_is_single_use_under_concurrent_requests(
    setup: Setup, pg_engine: Engine
) -> None:
    group, _ = kyc_reviewer(
        pg_engine, role="group_leader", organization_id=setup.group_id, kind="group"
    )
    _add_recent_totp_proof(pg_engine, group)
    _, beneficiary_id, membership_id = _seed_contribution_client_member(
        setup, pg_engine, email="welfare-proposal-race@example.test", group_id=setup.group_id
    )
    path = f"/api/v1/admin/finance/groups/{setup.group_id}/welfare-fund-proposals"
    body = proposal_with_evidence(
        setup,
        path,
        group,
        {
            "beneficiary_id": str(beneficiary_id),
            "beneficiary_membership_id": str(membership_id),
            "purpose": "disaster",
            "target_minor": "900",
            "closes_at": (datetime.now(UTC) + timedelta(days=2)).isoformat(),
            "allow_partial_before_target": False,
        },
    )
    with ThreadPoolExecutor(max_workers=2) as executor:
        outcomes = list(
            executor.map(
                lambda headers: setup.client.post(path, headers=headers, json=body),
                (_key(group), _key(group)),
            )
        )
    assert sorted(response.status_code for response in outcomes) == [201, 409]
    with pg_engine.connect() as connection:
        assert (
            connection.scalar(
                text(
                    "SELECT count(*) FROM uvse_finance_welfare_proposal_evidence WHERE proposal_id IS NOT NULL"
                )
            )
            == 1
        )


def legacy_welfare_proposal(
    setup: Setup,
    engine: Engine,
    leader_assignment: UUID,
    *,
    target: int,
    opened: bool,
    partial: bool = False,
) -> tuple[str, UUID, UUID]:
    """Create historical records before the proposal evidence table existed."""
    _, beneficiary_id, membership_id = _seed_contribution_client_member(
        setup,
        engine,
        email=f"welfare-proposal-legacy-{uuid4()}@example.test",
        group_id=setup.group_id,
    )
    config = migration_config()
    with engine.begin() as connection:
        config.attributes["connection"] = connection
        command.downgrade(config, "0187_exit_payout_failure")
    proposal_id, evidence_id = uuid4(), uuid4()
    evidence_sha256 = "c" * 64
    with Session(engine) as session, session.begin():
        proposer = session.get_one(AdminAssignment, leader_assignment).user_id
        now = session.execute(select(func.clock_timestamp())).scalar_one()
        closes_at = (now + timedelta(days=1)).astimezone(UTC)
        digest = sha256(
            "\0".join(
                (
                    "uvse.welfare.proposal.v1",
                    str(setup.group_id),
                    str(setup.cbo_id),
                    str(setup.branch_id),
                    str(beneficiary_id),
                    str(membership_id),
                    "disaster",
                    str(target),
                    closes_at.isoformat(),
                    "true" if partial else "false",
                    str(evidence_id),
                    evidence_sha256,
                    "case_specific_hold",
                )
            ).encode()
        ).hexdigest()
        audit = append_audit(
            session,
            actor_type="user",
            actor_id=proposer,
            action="finance.welfare.fund.proposed",
            resource_type="finance_welfare_fund_proposal",
            resource_id=proposal_id,
            scope_id=setup.group_id,
            request_id=uuid4(),
            outcome="success",
            details={"purpose": "welfare_fund", "amount_minor": target},
        )
        session.add(
            WelfareFundProposal(
                id=proposal_id,
                group_id=setup.group_id,
                cbo_id=setup.cbo_id,
                branch_id=setup.branch_id,
                proposer_id=proposer,
                proposer_assignment_id=leader_assignment,
                beneficiary_id=beneficiary_id,
                beneficiary_membership_id=membership_id,
                purpose="disaster",
                target_minor=target,
                closes_at=closes_at,
                allow_partial_before_target=partial,
                evidence_id=evidence_id,
                evidence_sha256=evidence_sha256,
                terms_sha256=digest,
                proposed_at=now,
                audit_id=audit.id,
            )
        )
        session.flush()
        if opened:
            ledger = ensure_account(
                session,
                code=welfare_fund_ledger_code(proposal_id),
                name="Synthetic welfare fund",
                account_type="liability",
                normal_side="credit",
            )
            opening = append_audit(
                session,
                actor_type="user",
                actor_id=proposer,
                action="finance.welfare.fund.opened",
                resource_type="finance_welfare_fund",
                resource_id=proposal_id,
                scope_id=setup.group_id,
                request_id=uuid4(),
                outcome="success",
                details={"state": "open"},
            )
            session.add(
                WelfareFund(
                    proposal_id=proposal_id,
                    ledger_account_id=ledger,
                    opened_at=now,
                    opened_audit_id=opening.id,
                )
            )
    with engine.begin() as connection:
        config.attributes["connection"] = connection
        command.upgrade(config, "head")
    return (
        f"/api/v1/admin/finance/groups/{setup.group_id}/welfare-fund-proposals/{proposal_id}/fund",
        proposal_id,
        beneficiary_id,
    )


@pytest.mark.postgres
def test_welfare_upgrade_preserves_open_fund_and_holds_uncustodied_proposal(
    setup: Setup, pg_engine: Engine
) -> None:
    group, assignment = kyc_reviewer(
        pg_engine, role="group_leader", organization_id=setup.group_id, kind="group"
    )
    assert assignment is not None
    _add_recent_totp_proof(pg_engine, group)
    old_open, _, _ = legacy_welfare_proposal(setup, pg_engine, assignment, target=1000, opened=True)
    waiting, _, _ = legacy_welfare_proposal(setup, pg_engine, assignment, target=1000, opened=False)
    fund = setup.client.get(old_open, headers=group)
    assert fund.status_code == 200 and fund.json()["state"] == "open"
    assert setup.client.put(old_open, headers=group).json() == fund.json()
    assert setup.client.get(waiting.removesuffix("/fund"), headers=group).status_code == 200
    refused = setup.client.put(waiting, headers=group)
    assert refused.status_code == 409
    assert refused.json()["error"]["code"] == "finance_welfare_proposal_evidence_required"
