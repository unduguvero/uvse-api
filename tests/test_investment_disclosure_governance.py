"""Investment disclosure publication needs exact private and independent sponsor evidence."""

from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from uuid import UUID, uuid4

import pytest
from conftest import migration_config
from sqlalchemy import Engine, func, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session
from test_finance_lending_api import _add_recent_totp_proof
from test_signup_http import Setup, _seed_contribution_client_member, kyc_reviewer
from test_signup_http import setup as setup

from alembic import command
from uvse_api.api.journeys import application
from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.domains.finance.holds.models import FinanceHold
from uvse_api.domains.finance.investments.governance import record_investment_publication
from uvse_api.domains.finance.investments.models import (
    FinanceInvestmentDraft,
    FinanceInvestmentOpportunity,
    FinanceInvestmentVersion,
)
from uvse_api.domains.finance.ledger.models import FinanceJournalBatch
from uvse_api.domains.iam.persons.models import IdentityPersonBinding, VerifiedPerson
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.organizations.models import Organization

_CATALOGUE = "/api/v1/client/grow/investment-opportunities"
pytestmark = pytest.mark.postgres


def _path(sponsor_id: UUID) -> str:
    return f"/api/v1/admin/grow/investment-sponsors/{sponsor_id}/investment-drafts"


def _key(actor: dict[str, str]) -> dict[str, str]:
    return actor | {"Idempotency-Key": str(uuid4())}


def _payload() -> dict[str, object]:
    return {
        "expected_version": 0,
        "title": "Synthetic agricultural opportunity · Mfano",
        "provider_name": "Synthetic provider",
        "provider_reference": "synthetic-provider",
        "provider_authorization_reference": "synthetic-provider-record",
        "provider_authorization_sha256": sha256(
            b"Synthetic provider authority evidence"
        ).hexdigest(),
        "disclosure_reference": "synthetic-opportunity-evidence",
        "terms": "This synthetic opportunity uses fixture terms.",
        "risk_disclosure": "Mitaji inaweza kupotea. Capital may be lost.",
        "expires_at": (datetime.now(UTC) + timedelta(days=2)).isoformat(),
    }


def _approval(draft: dict[str, object]) -> dict[str, object]:
    return {
        "expected_version": draft["version"],
        "review_sha256": draft["review_sha256"],
        "confirm_provider_authorization": True,
    }


def _admin(engine: Engine, sponsor_id: UUID, kind: str, *, totp: bool = True) -> dict[str, str]:
    headers, _ = kyc_reviewer(engine, role=f"{kind}_admin", organization_id=sponsor_id, kind=kind)
    if totp:
        _add_recent_totp_proof(engine, headers)
    return headers


def _login(session: Session, headers: dict[str, str]) -> IdentitySession:
    return session.scalars(
        select(IdentitySession).where(
            IdentitySession.token_digest
            == sha256(headers["Authorization"].split()[1].encode()).hexdigest()
        )
    ).one()


@pytest.mark.parametrize("scope_kind", ["branch", "foundation"])
def test_investment_publication_requires_exact_independent_same_sponsor_review(
    setup: Setup, pg_engine: Engine, scope_kind: str
) -> None:
    sponsor = setup.branch_id if scope_kind == "branch" else setup.foundation_id
    outsider_id = setup.foundation_id if scope_kind == "branch" else setup.branch_id
    other_kind = "foundation" if scope_kind == "branch" else "branch"
    draft_admin = _admin(pg_engine, sponsor, scope_kind)
    reviewer = _admin(pg_engine, sponsor, scope_kind)
    linked = _admin(pg_engine, sponsor, scope_kind)
    no_totp = _admin(pg_engine, sponsor, scope_kind, totp=False)
    outsider = _admin(pg_engine, outsider_id, other_kind)
    cbo = _admin(pg_engine, setup.cbo_id, "cbo")
    with Session(pg_engine) as session, session.begin():
        foreign = Organization(
            kind=scope_kind,
            name=f"Unrelated synthetic {scope_kind}",
            parent_id=setup.foundation_id if scope_kind == "branch" else None,
            parent_kind="foundation" if scope_kind == "branch" else None,
        )
        session.add(foreign)
        session.flush()
        foreign_id = foreign.id
    outside_same_role = _admin(pg_engine, foreign_id, scope_kind)
    member, _, _ = _seed_contribution_client_member(
        setup, pg_engine, email=f"governance-{scope_kind}@example.test"
    )
    path = _path(sponsor)
    body = _payload()
    for unbound in (outsider, outside_same_role, cbo):
        assert setup.client.get(path, headers=unbound).status_code == 403
        assert setup.client.post(path, headers=_key(unbound), json=body).status_code == 403
    assert setup.client.post(path, headers=_key(member), json=body).status_code == 401
    assert setup.client.post(path, headers=_key(no_totp), json=body).status_code == 403
    assert (
        setup.client.post(
            path,
            headers=_key(draft_admin),
            json=body | {"provider_authorization_reference": "live-issuer"},
        ).status_code
        == 422
    )
    with Session(pg_engine) as session:
        journal_before = session.scalar(select(func.count()).select_from(FinanceJournalBatch))
        holds_before = session.scalar(select(func.count()).select_from(FinanceHold))

    draft_key = _key(draft_admin)
    created = setup.client.post(path, headers=draft_key, json=body)
    assert created.status_code == 201, created.text
    draft = created.json()
    assert draft["state"] == "draft" and draft["scope_kind"] == scope_kind
    assert setup.client.post(path, headers=draft_key, json=body).json() == draft
    changed = setup.client.post(path, headers=draft_key, json=body | {"title": "Changed"})
    assert (
        changed.status_code == 409
        and changed.json()["error"]["code"] == "idempotency_payload_conflict"
    )
    assert setup.client.get(path, headers=reviewer).json()["items"] == [draft]
    assert setup.client.get(_CATALOGUE, headers=member).json()["items"] == []

    approve = f"{path}/{draft['draft_id']}/approve"
    payload = _approval(draft)
    for unbound in (outsider, outside_same_role, cbo, no_totp):
        denied = setup.client.post(approve, headers=_key(unbound), json=payload)
        assert denied.status_code == 403, denied.text
    denied = setup.client.post(approve, headers=_key(draft_admin), json=payload)
    assert (
        denied.status_code == 403
        and denied.json()["error"]["code"] == "investment_independent_approver_required"
    )
    with Session(pg_engine) as session, session.begin():
        person = VerifiedPerson(verification_method="manual_photo_id")
        session.add(person)
        session.flush()
        session.add_all(
            [
                IdentityPersonBinding(
                    identity_id=_login(session, account).user_id, person_id=person.id
                )
                for account in (draft_admin, linked)
            ]
        )
    denied = setup.client.post(approve, headers=_key(linked), json=payload)
    assert (
        denied.status_code == 403
        and denied.json()["error"]["code"] == "investment_independent_approver_required"
    )
    assert (
        setup.client.post(
            approve,
            headers=_key(reviewer),
            json=payload | {"confirm_provider_authorization": False},
        ).status_code
        == 422
    )
    stale = setup.client.post(
        approve, headers=_key(reviewer), json=payload | {"review_sha256": "f" * 64}
    )
    assert stale.status_code == 409, stale.text
    assert setup.client.get(_CATALOGUE, headers=member).json()["items"] == []

    with Session(pg_engine) as session, session.begin():
        exact = session.get_one(FinanceInvestmentDraft, UUID(draft["draft_id"]))
        opportunity = session.get_one(FinanceInvestmentOpportunity, exact.opportunity_id)
        mismatched = FinanceInvestmentDraft(
            **{
                column.key: getattr(exact, column.key)
                for column in FinanceInvestmentDraft.__table__.columns
            }
        )
        mismatched.title = "Terms the reviewer did not approve"
        login = _login(session, reviewer)
        assert login.assignment_id is not None
        with (
            pytest.raises(DBAPIError, match="requires exact independent sponsor evidence"),
            session.begin_nested(),
        ):
            record_investment_publication(
                session,
                opportunity=opportunity,
                draft=mismatched,
                reviewer_id=login.user_id,
                reviewer_session_id=login.id,
                reviewer_assignment_id=login.assignment_id,
                effective_at=datetime.now(UTC),
                request_id=uuid4(),
            )
        assert session.get(FinanceInvestmentVersion, exact.id) is None

    approval_key = _key(reviewer)
    published = setup.client.post(approve, headers=approval_key, json=payload)
    assert published.status_code == 200, published.text
    assert published.headers["cache-control"] == "no-store"
    assert published.json()["state"] == "published"
    assert setup.client.post(approve, headers=approval_key, json=payload).json() == published.json()
    assert setup.client.post(approve, headers=_key(reviewer), json=payload).status_code == 409

    catalogue = setup.client.get(_CATALOGUE, headers=member).json()
    assert catalogue["investment_actions_enabled"] is False
    assert len(catalogue["items"]) == 1
    visible = catalogue["items"][0]
    assert visible["version_id"] == draft["draft_id"]
    assert (
        visible["terms"] == body["terms"] and visible["risk_disclosure"] == body["risk_disclosure"]
    )
    assert not {
        "drafter_id",
        "review_sha256",
        "provider_authorization_reference",
        "provider_authorization_sha256",
    } & set(visible)

    with Session(pg_engine) as session, session.begin():
        row_id = UUID(draft["draft_id"])
        exact = session.get_one(FinanceInvestmentDraft, row_id)
        version = session.get_one(FinanceInvestmentVersion, row_id)
        approval_record = session.get_one(AuditRecord, version.approval_audit_id)
        provider_record = session.get_one(AuditRecord, version.provider_audit_id)
        assert (
            approval_record.actor_id
            == provider_record.actor_id
            == _login(session, reviewer).user_id
        )
        assert version.reviewer_session_id == _login(session, reviewer).id
        assert approval_record.details["terms_sha256"] == f"sha256:{exact.review_sha256}"
        assert (
            provider_record.details["terms_sha256"]
            == f"sha256:{exact.provider_authorization_sha256}"
        )
        assert (
            session.scalar(select(func.count()).select_from(FinanceJournalBatch)) == journal_before
        )
        assert session.scalar(select(func.count()).select_from(FinanceHold)) == holds_before
        for table in ("uvse_finance_investment_draft", "uvse_finance_investment_version"):
            for statement in (
                f"UPDATE {table} SET title = 'edited' WHERE id = :id",
                f"TRUNCATE {table}",
            ):
                with (
                    pytest.raises(DBAPIError, match="history is immutable"),
                    session.begin_nested(),
                ):
                    session.execute(text(statement), {"id": row_id})
        login = _login(session, reviewer)
        login.revoked_at = datetime.now(UTC)
    assert setup.client.post(approve, headers=approval_key, json=payload).status_code == 401


def test_competing_investment_drafts_share_one_publication_revision(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    sponsor = setup.branch_id
    drafter = _admin(pg_engine, sponsor, "branch")
    reviewers = [_admin(pg_engine, sponsor, "branch") for _ in range(2)]
    path = _path(sponsor)
    initial = setup.client.post(path, headers=_key(drafter), json=_payload())
    assert initial.status_code == 201, initial.text
    drafts = [initial.json()]
    next_draft = setup.client.post(
        path,
        headers=_key(drafter),
        json=_payload() | {"opportunity_id": drafts[0]["opportunity_id"]},
    )
    assert next_draft.status_code == 201, next_draft.text
    drafts.append(next_draft.json())

    def approve(index: int) -> int:
        draft = drafts[index]
        return setup.client.post(
            f"{path}/{draft['draft_id']}/approve",
            headers=_key(reviewers[index]),
            json=_approval(draft),
        ).status_code

    with ThreadPoolExecutor(max_workers=2) as executor:
        assert sorted(executor.map(approve, range(2))) == [200, 409]
    with pg_engine.connect() as conn:
        assert conn.scalar(select(func.count()).select_from(FinanceInvestmentDraft)) == 2
        assert conn.scalar(select(func.count()).select_from(FinanceInvestmentVersion)) == 1

    with pg_engine.begin() as conn:
        migration = migration_config()
        migration.attributes["connection"] = conn
        with (
            pytest.raises(RuntimeError, match="governance history requires retention"),
            conn.begin_nested(),
        ):
            command.downgrade(migration, "0147_mgr_cbo_guarantee_void")

    settings = application.get_settings().model_copy(
        update={"environment": "production", "database_url": "postgresql+psycopg://db/uvse"}
    )
    monkeypatch.setattr(application, "get_settings", lambda: settings)
    assert setup.client.get(path, headers=drafter).status_code == 503
    assert setup.client.post(path, headers=_key(drafter), json=_payload()).status_code == 503
