"""Synthetic evidence custody and isolation on disposable PostgreSQL only."""

from collections.abc import AsyncGenerator
from datetime import timedelta
from hashlib import sha256
from uuid import UUID, uuid4

import pytest
from conftest import migrate, migration_config
from fastapi import Request
from sqlalchemy import Engine, func, select, text, update
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session
from test_finance_collective_goal_installments import (
    _admin,
    _approve_business_plan,
    _body,
    _propose,
    _request_path,
)
from test_finance_collective_goal_plans import _case, _image, _key, _proposal, _upload_evidence
from test_finance_lending_api import _add_recent_totp_proof
from test_signup_http import Setup, _seed_contribution_client_member, kyc_reviewer
from test_signup_http import setup as setup

from alembic import command
from uvse_api.api.journeys import finance_collective_goal_plans
from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.domains.finance.contribution_programs.collective_goal_evidence_models import (
    CollectiveGoalEvidence,
)
from uvse_api.domains.finance.ledger.models import FinanceJournalBatch
from uvse_api.domains.iam.mfa.models import MfaSessionProof
from uvse_api.domains.iam.persons.models import IdentityPersonBinding
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.organizations.models import AdminAssignment, Organization
from uvse_api.integrations.private_storage.cipher import MAX_DOCUMENT_BYTES


@pytest.mark.postgres
@pytest.mark.parametrize("kind", ["group", "cbo"])
def test_collective_plan_custody_verifies_bytes_owner_and_current_oversight(
    setup: Setup,
    pg_engine: Engine,
    monkeypatch: pytest.MonkeyPatch,
    kind: str,
) -> None:
    case = _case(setup, pg_engine, monkeypatch, kind=kind)
    upload = f"{case.path}/evidence"
    media_type, image_format = ("image/png", "PNG") if kind == "group" else ("image/jpeg", "JPEG")
    headers = {**case.proposer[0], "Content-Type": media_type}
    source = _image(image_format, width=256 if kind == "group" else 8)
    if kind == "group":
        assert len(source) > 65536
    assert setup.client.post(upload, headers=headers, content=b"invalid PNG").status_code == 422
    oversized = setup.client.post(upload, headers=headers, content=b"x" * (MAX_DOCUMENT_BYTES + 1))
    assert oversized.status_code == 413
    assert oversized.json()["error"]["code"] == "finance_collective_evidence_too_large"
    assert (
        setup.client.post(
            upload, headers={**headers, "Content-Type": "application/pdf"}, content=source
        ).status_code
        == 415
    )
    assert (
        setup.client.post(
            upload, headers={**case.reviewer, "Content-Type": "image/png"}, content=source
        ).status_code
        == 401
    )
    assert (
        setup.client.post(
            upload, headers={**case.alternate[0], "Content-Type": "image/png"}, content=source
        ).status_code
        == 404
    )

    submitted = setup.client.post(upload, headers=headers, content=source)
    assert submitted.status_code == 201, submitted.text
    assert submitted.headers["cache-control"] == "no-store"
    receipt = submitted.json()
    assert setup.client.post(upload, headers=headers, content=source).json() == receipt
    reference = {"reference_id": receipt["reference_id"], "sha256": receipt["sha256"]}
    # Another executive can upload for their own disclosure but cannot attach this owner's bytes.
    foreign = setup.client.post(
        case.path,
        headers=_key(case.secretary[0]),
        json=_proposal(setup, case, evidence=[reference]),
    )
    assert foreign.status_code == 404, foreign.text
    wrong_digest = setup.client.post(
        case.path,
        headers=_key(case.proposer[0]),
        json=_proposal(setup, case, evidence=[{**reference, "sha256": "0" * 64}]),
    )
    assert wrong_digest.status_code == 404, wrong_digest.text
    proposed = setup.client.post(
        case.path, headers=_key(case.proposer[0]), json=_proposal(setup, case, evidence=[reference])
    )
    assert proposed.status_code == 201, proposed.text
    read_path = f"{case.path}/{proposed.json()['plan_id']}/evidence/{receipt['reference_id']}"
    assert setup.client.get(_admin(read_path), headers=case.reviewer).status_code == 403
    _add_recent_totp_proof(pg_engine, case.reviewer)
    _add_recent_totp_proof(pg_engine, case.wrong_reviewer)
    for path, reader in (
        (read_path, case.proposer[0]),
        (read_path, case.alternate[0]),
        (_admin(read_path), case.reviewer),
    ):
        fetched = setup.client.get(path, headers=reader)
        assert fetched.status_code == 200, fetched.text
        assert fetched.headers["cache-control"] == "no-store"
        assert fetched.headers["content-type"] == media_type
        assert fetched.headers["x-content-type-options"] == "nosniff"
        assert sha256(fetched.content).hexdigest() == receipt["sha256"]
        assert len(fetched.content) == receipt["byte_size"]
    for reader in (case.beneficiary[0], case.linked[0], case.outsider[0]):
        assert setup.client.get(read_path, headers=reader).status_code == 404
    assert setup.client.get(_admin(read_path), headers=case.wrong_reviewer).status_code == 403
    assert setup.client.get(read_path, headers=case.reviewer).status_code == 401

    with Session(pg_engine) as session, session.begin():
        foundation = Organization(kind="foundation", name="Other Foundation")
        session.add(foundation)
        session.flush()
        branch = Organization(
            kind="branch", name="Other Branch", parent_id=foundation.id, parent_kind="foundation"
        )
        session.add(branch)
        session.flush()
        cbo = Organization(kind="cbo", name="Other CBO", parent_id=branch.id, parent_kind="branch")
        session.add(cbo)
        session.flush()
        other_scope_id = cbo.id
        if kind == "group":
            group = Organization(
                kind="group", name="Other Group", parent_id=cbo.id, parent_kind="cbo"
            )
            session.add(group)
            session.flush()
            other_scope_id = group.id
    outside_tenant, _ = kyc_reviewer(
        pg_engine,
        role="group_leader" if kind == "group" else "cbo_admin",
        organization_id=other_scope_id,
        kind=kind,
    )
    _add_recent_totp_proof(pg_engine, outside_tenant)
    assert setup.client.get(_admin(read_path), headers=outside_tenant).status_code == 403

    with Session(pg_engine) as session, session.begin():
        row = session.get_one(CollectiveGoalEvidence, UUID(receipt["reference_id"]))
        assert row.goal_id == case.goal_id and row.plan_id is None
        assert row.ciphertext != source and len(row.ciphertext) == row.byte_size + 28
        assert session.scalar(select(func.count()).select_from(FinanceJournalBatch)) == 0
        uploads = select(AuditRecord).where(
            AuditRecord.action == "finance.collective_goal.evidence_uploaded"
        )
        assert session.scalars(uploads).one().details == {}
        with pytest.raises(DBAPIError, match="Collective goal evidence is immutable"):
            with session.begin_nested():
                session.execute(update(CollectiveGoalEvidence).values(ciphertext=source))
    with pytest.raises(DBAPIError, match="Verified collective goal evidence requires retention"):
        with pg_engine.begin() as connection:
            config = migration_config()
            config.attributes["connection"] = connection
            command.downgrade(config, "0161_member_exit_review")


@pytest.mark.postgres
def test_installment_attachment_is_private_and_exact_to_the_approved_plan(
    setup: Setup,
    pg_engine: Engine,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    case = _case(setup, pg_engine, monkeypatch, kind="group")
    plan = _propose(setup, case)
    path = _request_path(case, plan)
    assert (
        setup.client.post(
            f"{path}/evidence",
            headers={**case.proposer[0], "Content-Type": "image/png"},
            content=_image(),
        ).status_code
        == 409
    )
    _approve_business_plan(setup, case, plan)
    # Goal-level and installment references use different bindings.
    goal_ref = _upload_evidence(setup, case.path, case.proposer[0])
    assert (
        setup.client.post(
            path, headers=_key(case.proposer[0]), json=_body(plan, 1000, goal_ref)
        ).status_code
        == 404
    )
    evidence = _upload_evidence(setup, path, case.proposer[0])
    other_evidence = _upload_evidence(setup, path, case.proposer[0])
    assert (
        setup.client.post(
            path, headers=_key(case.secretary[0]), json=_body(plan, 1000, evidence)
        ).status_code
        == 404
    )
    reserved = setup.client.post(
        path, headers=_key(case.proposer[0]), json=_body(plan, 1000, evidence)
    )
    assert reserved.status_code == 201, reserved.text
    read_path = f"{path}/{reserved.json()['installment_id']}/evidence/{evidence['reference_id']}"
    assert setup.client.get(read_path, headers=case.secretary[0]).status_code == 404
    assert setup.client.get(read_path, headers=case.outsider[0]).status_code == 404
    assert (
        setup.client.get(
            read_path.replace(evidence["reference_id"], other_evidence["reference_id"]),
            headers=case.proposer[0],
        ).status_code
        == 404
    )
    assert setup.client.get(_admin(read_path), headers=case.reviewer).status_code == 403
    _add_recent_totp_proof(pg_engine, case.reviewer)
    linked, assignment_id = kyc_reviewer(
        pg_engine, role="group_leader", organization_id=case.organization_id, kind="group"
    )
    _add_recent_totp_proof(pg_engine, linked)
    with Session(pg_engine) as session, session.begin():
        assert assignment_id is not None
        admin = session.get_one(AdminAssignment, assignment_id)
        session.add(IdentityPersonBinding(person_id=case.person_id, identity_id=admin.user_id))
    denied = setup.client.get(_admin(read_path), headers=linked)
    assert (
        denied.status_code == 403
        and denied.json()["error"]["code"] == "finance_collective_installment_independence_required"
    )
    for resource, reader in ((read_path, case.proposer[0]), (_admin(read_path), case.reviewer)):
        fetched = setup.client.get(resource, headers=reader)
        assert fetched.status_code == 200, fetched.text
        assert sha256(fetched.content).hexdigest() == evidence["sha256"]

    next_plan = _propose(setup, case, prior=1)
    _approve_business_plan(setup, case, next_plan)
    next_path = _request_path(case, next_plan)
    wrong_revision = setup.client.post(
        next_path, headers=_key(case.proposer[0]), json=_body(next_plan, 1000, evidence)
    )
    assert wrong_revision.status_code == 404, wrong_revision.text
    assert setup.client.get(read_path, headers=case.proposer[0]).status_code == 200
    assert setup.client.get(_admin(read_path), headers=case.reviewer).status_code == 409


@pytest.mark.postgres
def test_legacy_collective_reference_remains_readable_without_private_bytes(
    setup: Setup,
    pg_engine: Engine,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    case = _case(setup, pg_engine, monkeypatch, kind="group")
    legacy_reference = {"reference_id": str(uuid4()), "sha256": "a" * 64}
    with pg_engine.begin() as connection:
        config = migration_config()
        config.attributes["connection"] = connection
        command.downgrade(config, "0161_member_exit_review")
    with monkeypatch.context() as legacy:
        legacy.setattr(
            finance_collective_goal_plans, "require_uploaded_evidence", lambda *args, **kwargs: None
        )
        legacy.setattr(finance_collective_goal_plans, "require_plan_evidence", lambda *_: None)
        proposed = setup.client.post(
            case.path,
            headers=_key(case.proposer[0]),
            json=_proposal(setup, case, evidence=[legacy_reference]),
        )
        assert proposed.status_code == 201, proposed.text
        plan = proposed.json()
        ballot_path = f"{case.path}/{plan['plan_id']}/votes"
        original_key = _key(case.alternate[0])
        original_body = {
            "office": "chairperson",
            "decision": "approve",
            "terms_digest": plan["terms_digest"],
        }
        recorded = setup.client.post(ballot_path, headers=original_key, json=original_body)
        assert recorded.status_code == 200, recorded.text
    migrate(pg_engine)
    details = setup.client.get(f"{case.path}/current", headers=case.proposer[0])
    assert details.status_code == 200 and details.json()["evidence_refs"] == [legacy_reference]
    read_path = (
        f"{case.path}/{proposed.json()['plan_id']}/evidence/{legacy_reference['reference_id']}"
    )
    assert setup.client.get(read_path, headers=case.proposer[0]).status_code == 404
    retried = setup.client.post(ballot_path, headers=original_key, json=original_body)
    assert retried.status_code == 200 and retried.json() == recorded.json()
    next_body = {**original_body, "office": "secretary"}
    denied = setup.client.post(ballot_path, headers=_key(case.secretary[0]), json=next_body)
    assert denied.status_code == 404
    assert denied.json()["error"]["code"] == "finance_collective_evidence_unavailable"
    declined = setup.client.post(
        ballot_path,
        headers=_key(case.secretary[0]),
        json={**next_body, "decision": "decline"},
    )
    assert declined.status_code == 200, declined.text


@pytest.mark.postgres
def test_plan_bytes_follow_remaining_offices_and_exact_recorded_voters(
    setup: Setup,
    pg_engine: Engine,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    case = _case(setup, pg_engine, monkeypatch, kind="group")
    unused, _, _ = _seed_contribution_client_member(
        setup,
        pg_engine,
        group_id=setup.group_id,
        email="unused-evidence-voter@example.test",
    )
    _add_recent_totp_proof(pg_engine, unused)
    evidence = _upload_evidence(setup, case.path, case.proposer[0])
    proposed = setup.client.post(
        case.path,
        headers=_key(case.proposer[0]),
        json=_proposal(setup, case, evidence=[evidence]),
    )
    assert proposed.status_code == 201, proposed.text
    plan = proposed.json()
    plan_path = f"{case.path}/{plan['plan_id']}"
    read_path = f"{plan_path}/evidence/{evidence['reference_id']}"
    assert setup.client.get(read_path, headers=unused).status_code == 200

    def approve(headers: dict[str, str], office: str) -> None:
        result = setup.client.post(
            f"{plan_path}/votes",
            headers=_key(headers),
            json={"office": office, "decision": "approve", "terms_digest": plan["terms_digest"]},
        )
        assert result.status_code == 200, result.text

    approve(case.alternate[0], "chairperson")
    approve(case.second_alternate[0], "treasurer")
    assert setup.client.get(read_path, headers=unused).status_code == 404
    assert setup.client.get(read_path, headers=case.alternate[0]).status_code == 200
    assert setup.client.get(read_path, headers=case.secretary[0]).status_code == 200
    approve(case.secretary[0], "secretary")
    assert setup.client.get(read_path, headers=unused).status_code == 404
    for reader in (case.proposer, case.alternate, case.secretary, case.second_alternate):
        assert setup.client.get(read_path, headers=reader[0]).status_code == 200


@pytest.mark.postgres
def test_collective_upload_authorizes_before_reading_and_rechecks_after_streaming(
    setup: Setup,
    pg_engine: Engine,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    case = _case(setup, pg_engine, monkeypatch, kind="group")
    upload = f"{case.path}/evidence"
    source = _image()
    original_stream = Request.stream
    reads = 0

    async def observed_stream(request: Request) -> AsyncGenerator[bytes]:
        nonlocal reads
        if type(request) is Request:
            reads += 1
        async for chunk in original_stream(request):
            yield chunk

    monkeypatch.setattr(Request, "stream", observed_stream)
    wrong_scope = {**case.outsider[0], "Content-Type": "image/png"}
    assert setup.client.post(upload, headers=wrong_scope, content=source).status_code == 404
    with Session(pg_engine) as session, session.begin():
        proof = session.scalars(
            select(MfaSessionProof).where(MfaSessionProof.user_id == case.proposer[1]),
        ).one()
        proof.verified_at -= timedelta(minutes=6)
        session_id = proof.session_id
    uploader = {**case.proposer[0], "Content-Type": "image/png"}
    missing_mfa = setup.client.post(upload, headers=uploader, content=source)
    assert missing_mfa.status_code == 403
    assert missing_mfa.json()["error"]["code"] == "mfa_recent_proof_required"
    assert reads == 0
    with Session(pg_engine) as session, session.begin():
        session.get_one(MfaSessionProof, session_id).verified_at = session.execute(
            select(func.clock_timestamp())
        ).scalar_one()

    async def revoke_during_stream(request: Request) -> AsyncGenerator[bytes]:
        if type(request) is Request:
            with Session(pg_engine) as other, other.begin():
                other.execute(text("SET LOCAL lock_timeout = '1s'"))
                other.get_one(IdentitySession, session_id).revoked_at = other.execute(
                    select(func.clock_timestamp())
                ).scalar_one()
        async for chunk in observed_stream(request):
            yield chunk

    monkeypatch.setattr(Request, "stream", revoke_during_stream)
    assert setup.client.post(upload, headers=uploader, content=source).status_code == 401
    assert reads == 1
    with Session(pg_engine) as session:
        assert session.scalar(select(func.count()).select_from(CollectiveGoalEvidence)) == 0
