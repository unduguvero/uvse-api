"""Verify exact approval and atomic permanent-exit effects through the API."""

from dataclasses import replace
from uuid import UUID

import pytest
from sqlalchemy import Engine, func, select
from sqlalchemy.orm import Session
from test_finance_former_member_receipts import _historical_wallet_history, _reviewed_exit
from test_finance_member_exit import _CLIENT, ExitActors, _key, _request_body
from test_finance_member_exit import actors as actors
from test_refresh_http import initial_pair
from test_signup_http import Setup, _fund_synthetic_personal_wallet
from test_signup_http import setup as setup

from uvse_api.api.journeys import finance_member_exit
from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.domains.finance.ledger.models import FinanceJournalBatch
from uvse_api.domains.finance.member_exit.models import (
    MemberExitCompletion,
    MemberExitReview,
)
from uvse_api.domains.finance.policies.debit_limits import lock_wallet_debit_admission
from uvse_api.domains.finance.wallets.models import FinanceWallet, FinanceWalletBalance
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.iam.sessions.refresh_models import RefreshFamily
from uvse_api.domains.organizations.models import AdminAssignment, GroupPlacementRequest, Membership
from uvse_api.infrastructure.outbox.models import OutboxEvent

pytestmark = pytest.mark.postgres


def _terms(pg_engine: Engine, case_id: UUID) -> dict[str, str | int | bool]:
    with Session(pg_engine) as session:
        review = session.get_one(MemberExitReview, (case_id, 1))
        return {
            "expected_review_number": review.number,
            "expected_checklist_sha256": review.checklist_sha256,
            "confirm_permanent_exit": True,
        }


def test_exit_completion_revokes_authority_without_moving_funds(
    setup: Setup, pg_engine: Engine, actors: ExitActors
) -> None:
    pair = initial_pair(setup, pg_engine)
    with Session(pg_engine) as session:
        owner_session = session.get_one(IdentitySession, UUID(pair["session_id"]))
        assert owner_session.membership_id is not None
        membership_version = session.get_one(Membership, owner_session.membership_id).version
        security_version = owner_session.security_version
        actors = replace(
            actors,
            member={"Authorization": f"Bearer {pair['access_token']}"},
            member_id=owner_session.user_id,
            membership_id=owner_session.membership_id,
        )
    wallet_id = _historical_wallet_history(pg_engine, actors.member_id)
    case_id = _reviewed_exit(setup, pg_engine, actors, member_has_recent_proof=True)
    url = f"{_CLIENT}/{case_id}/complete"
    terms = _terms(pg_engine, case_id)
    headers = _key(actors.member)
    with Session(pg_engine) as session:
        journal_count = session.scalar(select(func.count()).select_from(FinanceJournalBatch))

    assert (
        setup.client.post(url, headers=_key(actors.outsider_member), json=terms).status_code == 404
    )
    assert setup.client.post(url, headers=_key(actors.reviewer), json=terms).status_code == 401
    assert (
        setup.client.post(
            url, headers=headers, json=terms | {"confirm_permanent_exit": False}
        ).status_code
        == 422
    )
    stale = setup.client.post(
        url, headers=headers, json=terms | {"expected_checklist_sha256": "0" * 64}
    )
    assert stale.status_code == 409, stale.text
    assert stale.json()["error"]["code"] == "finance_member_exit_checklist_changed"

    with Session(pg_engine) as writer, writer.begin():
        assert lock_wallet_debit_admission(writer, wallet_id)
        busy = setup.client.post(url, headers=headers, json=terms)
        assert busy.status_code == 409, busy.text
        assert busy.json()["error"]["code"] == "finance_member_exit_busy"
        assert writer.get(MemberExitCompletion, case_id) is None
        assert writer.get_one(Identity, actors.member_id).status == "active"

    completed = setup.client.post(url, headers=headers, json=terms)
    assert completed.status_code == 200, completed.text
    assert completed.headers["Cache-Control"] == "no-store"
    assert completed.json()["case_id"] == str(case_id)
    assert completed.json()["review_number"] == 1
    assert setup.client.post(url, headers=headers, json=terms).status_code == 401
    assert (
        setup.client.post(_CLIENT, headers=_key(actors.member), json=_request_body()).status_code
        == 401
    )
    assert (
        setup.client.get(f"{actors.admin_url}/{case_id}", headers=actors.outside).status_code == 404
    )
    admin_view = setup.client.get(f"{actors.admin_url}/{case_id}", headers=actors.reviewer)
    assert admin_view.status_code == 200, admin_view.text
    assert admin_view.json()["completion"] == completed.json()
    assert admin_view.json()["current_status"] == "completed"
    assert admin_view.json()["next_review_number"] is None
    assert (
        setup.client.post(
            "/api/v1/auth/refresh",
            json={"audience": "client", "refresh_token": pair["refresh_token"]},
        ).status_code
        == 403
    )

    with Session(pg_engine) as session:
        row = session.get_one(MemberExitCompletion, case_id)
        assert row.member_id == actors.member_id
        assert row.wallet_id == wallet_id
        identity = session.get_one(Identity, actors.member_id)
        assert identity.status == "closed" and identity.security_version == security_version + 1
        membership = session.get_one(Membership, actors.membership_id)
        assert membership.state == "revoked" and membership.version == membership_version + 1
        grant = session.get_one(RefreshFamily, UUID(pair["family_id"]))
        assert grant.revocation_reason == "security_changed"
        assert grant.revoked_at == membership.revoked_at
        sessions = session.scalars(
            select(IdentitySession).where(IdentitySession.user_id == actors.member_id)
        ).all()
        assert sessions and all(record.revoked_at is not None for record in sessions)
        assert (
            session.get_one(IdentitySession, UUID(pair["session_id"])).revoked_at
            == membership.revoked_at
        )
        assert session.get_one(FinanceWallet, wallet_id).state == "active"
        assert session.get_one(FinanceWalletBalance, wallet_id).posted_minor == 0
        assert (
            session.scalar(select(func.count()).select_from(FinanceJournalBatch)) == journal_count
        )
        audit = session.get_one(AuditRecord, row.audit_id)
        assert audit.actor_id == actors.member_id and audit.scope_id is None
        assert audit.action == "finance.member_exit.completed"
        assert audit.details == {
            "state": "completed",
            "terms_sha256": f"sha256:{terms['expected_checklist_sha256']}",
        }
        outbox = session.scalars(
            select(OutboxEvent).where(
                OutboxEvent.resource_id == case_id,
                OutboxEvent.event_type == "finance.member_exit.completed",
            )
        ).one()
        assert outbox.audit_record_id == row.audit_id


def test_exit_completion_rechecks_assets_after_clear_review(
    setup: Setup, pg_engine: Engine, actors: ExitActors
) -> None:
    case_id = _reviewed_exit(setup, pg_engine, actors)
    with Session(pg_engine) as session, session.begin():
        _fund_synthetic_personal_wallet(session, identity_id=actors.member_id, amount_minor=400)

    response = setup.client.post(
        f"{_CLIENT}/{case_id}/complete",
        headers=_key(actors.member),
        json=_terms(pg_engine, case_id),
    )
    assert response.status_code == 409, response.text
    assert response.json()["error"]["code"] == "finance_member_exit_checklist_changed"
    with Session(pg_engine) as session:
        assert session.get(MemberExitCompletion, case_id) is None
        assert session.get_one(Identity, actors.member_id).status == "active"
        assert session.get_one(Membership, actors.membership_id).state == "active"


def test_exit_completion_requires_the_approvers_current_branch_authority(
    setup: Setup, pg_engine: Engine, actors: ExitActors
) -> None:
    case_id = _reviewed_exit(setup, pg_engine, actors)
    with Session(pg_engine) as session, session.begin():
        review = session.get_one(MemberExitReview, (case_id, 1))
        assert review.assignment_id is not None
        assignment = session.get_one(AdminAssignment, review.assignment_id)
        revoked_at = session.execute(select(func.clock_timestamp())).scalar_one()
        assignment.state = "revoked"
        assignment.revoked_at = revoked_at
        assignment.version += 1

    response = setup.client.post(
        f"{_CLIENT}/{case_id}/complete",
        headers=_key(actors.member),
        json=_terms(pg_engine, case_id),
    )
    assert response.status_code == 409, response.text
    assert response.json()["error"]["code"] == "finance_member_exit_reviewer_authority_changed"
    with Session(pg_engine) as session:
        assert session.get(MemberExitCompletion, case_id) is None
        assert session.get_one(Identity, actors.member_id).security_version == 1


def test_exit_completion_rolls_back_authority_and_audit_when_the_command_fails(
    setup: Setup, pg_engine: Engine, actors: ExitActors, monkeypatch: pytest.MonkeyPatch
) -> None:
    case_id = _reviewed_exit(setup, pg_engine, actors)
    url = f"{_CLIENT}/{case_id}/complete"
    terms = _terms(pg_engine, case_id)
    headers = _key(actors.member)

    def fail_after_flush(_row: MemberExitCompletion) -> None:
        raise RuntimeError("synthetic completion failure")

    with monkeypatch.context() as patch:
        patch.setattr(finance_member_exit, "_completion_receipt", fail_after_flush)
        response = setup.client.post(url, headers=headers, json=terms)
    assert response.status_code == 503, response.text
    with Session(pg_engine) as session:
        assert session.get(MemberExitCompletion, case_id) is None
        assert session.get_one(Identity, actors.member_id).status == "active"
        assert session.get_one(Membership, actors.membership_id).state == "active"
        assert (
            session.scalar(
                select(AuditRecord.id).where(
                    AuditRecord.action == "finance.member_exit.completed",
                    AuditRecord.resource_id == case_id,
                )
            )
            is None
        )

    recovered = setup.client.post(url, headers=headers, json=terms)
    assert recovered.status_code == 200, recovered.text
    with Session(pg_engine) as session:
        assert session.get_one(MemberExitCompletion, case_id).wallet_id is None


def test_exit_completion_checks_placement_for_the_membership_being_closed(
    setup: Setup, pg_engine: Engine, actors: ExitActors
) -> None:
    case_id = _reviewed_exit(setup, pg_engine, actors)
    url = f"{_CLIENT}/{case_id}/complete"
    headers = _key(actors.member)
    terms = _terms(pg_engine, case_id)
    with Session(pg_engine) as session, session.begin():
        previous_membership = Membership(
            user_id=actors.member_id,
            cbo_id=setup.cbo_id,
            state="revoked",
            revoked_at=session.execute(select(func.clock_timestamp())).scalar_one(),
        )
        session.add(previous_membership)
        session.flush()
        requests = [
            GroupPlacementRequest(
                user_id=actors.member_id,
                membership_id=membership_id,
                group_id=setup.group_id,
                cbo_id=setup.cbo_id,
            )
            for membership_id in (previous_membership.id, actors.membership_id)
        ]
        session.add_all(requests)
        session.flush()
        old_id, current_id = (row.id for row in requests)

    blocked = setup.client.post(url, headers=headers, json=terms)
    assert blocked.status_code == 409, blocked.text
    assert blocked.json()["error"]["code"] == "finance_member_exit_checklist_changed"

    with Session(pg_engine) as session, session.begin():
        row = session.get_one(GroupPlacementRequest, current_id)
        review = session.get_one(MemberExitReview, (case_id, 1))
        row.decided_at = session.execute(select(func.clock_timestamp())).scalar_one()
        row.decided_by = review.actor_id
        row.state = "rejected"
        row.version += 1

    completed = setup.client.post(url, headers=headers, json=terms)
    assert completed.status_code == 200, completed.text
    with Session(pg_engine) as session:
        assert session.get_one(GroupPlacementRequest, old_id).state == "pending"
