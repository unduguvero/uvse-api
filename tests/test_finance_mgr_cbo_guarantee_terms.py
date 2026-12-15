"""Non-posting CBO guarantee governance for a real overdue MGR obligation."""

import json
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from secrets import token_urlsafe
from typing import Literal, cast
from uuid import UUID, uuid4
from zoneinfo import ZoneInfo

import pytest
from conftest import downgrade_migration_step, migration_config
from sqlalchemy import Engine, func, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session
from test_finance_group_penalty_waivers import GroupFixture, Member, _key
from test_finance_group_penalty_waivers import group_waiver as group_waiver
from test_finance_lending_api import _add_recent_totp_proof
from test_finance_mgr_recovery import RecoveryFixture
from test_finance_mgr_recovery import recovery_case as recovery_case
from test_finance_mgr_savings_application import _committed_grace_elapsed
from test_finance_mgr_savings_recovery import _finish_wallet_attempt, _path, _terms
from test_signup_http import Setup, _fund_synthetic_personal_wallet, kyc_reviewer
from test_signup_http import setup as setup

from alembic import command
from uvse_api.api.journeys import application, finance_requests
from uvse_api.api.journeys.finance_mgr_recovery_notice_worker import run_mgr_recovery_notices
from uvse_api.api.journeys.finance_mgr_savings_recovery_worker import run_mgr_savings_recovery
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.holds.service import create_hold, release_hold
from uvse_api.domains.finance.ledger.models import FinanceJournalBatch
from uvse_api.domains.finance.ledger.service import JournalLine, ensure_account, post_journal
from uvse_api.domains.finance.merry_go_round.cbo_guarantee_models import (
    MerryGoRoundCboGuaranteeAssent,
    MerryGoRoundCboGuaranteeCommitment,
    MerryGoRoundCboGuaranteeDelivery,
    MerryGoRoundCboGuaranteeVote,
)
from uvse_api.domains.finance.savings.models import FinanceSavingsAccount
from uvse_api.domains.finance.savings.personal import read_personal_savings_position
from uvse_api.domains.finance.wallets.models import FinanceWalletBalance
from uvse_api.domains.finance.wallets.service import ensure_organization_wallet
from uvse_api.domains.iam.mfa.models import MfaSessionProof
from uvse_api.domains.iam.persons.models import IdentityPersonBinding, VerifiedPerson
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.organizations.models import ExecutiveAppointment, Membership
from uvse_api.domains.organizations.service import SqlOrganizationAuthority

pytestmark = pytest.mark.postgres


def _seed_cbo(setup: Setup, engine: Engine, group: GroupFixture) -> tuple[UUID, tuple[Member, ...]]:
    members = group.proposer, group.beneficiary, group.treasurer
    with Session(engine) as session, session.begin():
        scope = SqlOrganizationAuthority(session).scope(setup.cbo_id)
        assert scope is not None
        wallet = ensure_organization_wallet(session, scope=scope)
        for office, member in zip(("chairperson", "secretary", "treasurer"), members, strict=True):
            session.add(
                ExecutiveAppointment(
                    membership_id=member[2],
                    member_user_id=member[1],
                    organization_id=setup.cbo_id,
                    organization_kind="cbo",
                    office=office,
                    state="active",
                    appointed_by=group.observer[1],
                    appointed_at=datetime.now(UTC) - timedelta(seconds=1),
                )
            )
        cash = ensure_account(
            session,
            code="test:mgr:guarantee:cash",
            name="Synthetic CBO wallet cash",
            account_type="asset",
            normal_side="debit",
        )
        audit = append_audit(
            session,
            actor_type="system",
            action="test.mgr.guarantee.wallet_funded",
            resource_type="finance_wallet",
            resource_id=wallet.id,
            request_id=uuid4(),
            outcome="success",
        )
        post_journal(
            session,
            source_type="test.mgr.guarantee.wallet_funded",
            source_id=uuid4(),
            audit_record_id=audit.id,
            lines=(
                JournalLine(cash, "debit", 50_000),
                JournalLine(wallet.ledger_account_id, "credit", 50_000),
            ),
        )
        return wallet.id, members


def _route(case: RecoveryFixture, audience: str = "client") -> str:
    return f"/api/v1/{audience}/grow/merry-go-round/obligations/{case.obligation_id}/cbo-guarantees"


def _terms_body(principal: int = 30_000, *, revision: int = 0) -> dict[str, object]:
    first = datetime.now(ZoneInfo("Africa/Nairobi")).date() + timedelta(days=2)
    return {
        "expected_revision": revision,
        "principal_minor": str(principal),
        "installments": [
            {"due_date": first.isoformat(), "amount_minor": str(principal // 2)},
            {
                "due_date": (first + timedelta(days=7)).isoformat(),
                "amount_minor": str(principal - principal // 2),
            },
        ],
    }


def _run_wallet_recovery(setup: Setup, engine: Engine, case: RecoveryFixture) -> None:
    run_mgr_recovery_notices(engine, environment="test")
    _finish_wallet_attempt(setup, engine, case)


def _agreement_sha(setup: Setup, member: Member, path: str) -> str:
    opened = setup.client.post(f"{path}/agreement", headers=member[0])
    assert opened.status_code == 200, opened.text
    assert opened.headers["cache-control"] == "no-store"
    digest = str(opened.json()["agreement_sha256"])
    assert sha256(opened.json()["agreement_text"].encode()).hexdigest() == digest
    return digest


def _selected_login(session: Session, member: Member) -> IdentitySession:
    token = member[0]["Authorization"].partition(" ")[2]
    return session.execute(
        select(IdentitySession).where(
            IdentitySession.token_digest == sha256(token.encode()).hexdigest()
        )
    ).scalar_one()


def _other_member_session(engine: Engine, member: Member) -> dict[str, str]:
    secret = token_urlsafe(32)
    with Session(engine) as session, session.begin():
        login = _selected_login(session, member)
        proof = session.get_one(MfaSessionProof, login.id)
        other = IdentitySession(
            user_id=member[1],
            token_digest=sha256(secret.encode()).hexdigest(),
            audience=login.audience,
            purpose=login.purpose,
            security_version=login.security_version,
            membership_id=member[2],
            expires_at=login.expires_at,
        )
        session.add(other)
        session.flush()
        session.add(
            MfaSessionProof(
                session_id=other.id,
                user_id=member[1],
                audience=login.audience,
                security_version=login.security_version,
                factor_id=proof.factor_id,
                factor_revision=proof.factor_revision,
                method="totp",
                verified_at=session.execute(select(func.clock_timestamp())).scalar_one(),
            )
        )
    return {"Authorization": f"Bearer {secret}"}


def _ready(session: Session, commitment_id: UUID) -> bool:
    return bool(
        session.scalar(
            text("""
        SELECT EXISTS (SELECT 1 FROM uvse_mgr_cbo_guarantee_ready(:id))
    """),
            {"id": commitment_id},
        )
    )


@pytest.mark.parametrize("author", ["client", "admin"])
def test_cbo_guarantee_terms_require_all_three_independent_incumbents_then_original_member(
    setup: Setup,
    pg_engine: Engine,
    recovery_case: RecoveryFixture,
    group_waiver: GroupFixture,
    author: Literal["client", "admin"],
) -> None:
    case = recovery_case
    wallet_id, officers = _seed_cbo(setup, pg_engine, group_waiver)
    _run_wallet_recovery(setup, pg_engine, case)
    admin, _ = kyc_reviewer(pg_engine, role="cbo_admin", organization_id=setup.cbo_id, kind="cbo")
    _add_recent_totp_proof(pg_engine, admin)
    branch, _ = kyc_reviewer(
        pg_engine, role="branch_admin", organization_id=setup.branch_id, kind="branch"
    )
    authored_by = case.actor[0] if author == "client" else admin
    route = _route(case, author)
    terms = _terms_body()
    with Session(pg_engine) as session:
        before = session.scalar(select(func.count()).select_from(FinanceJournalBatch))
    malformed = {
        **terms,
        "installments": [{"due_date": "2035-02-03", "amount_minor": "30001"}],
    }
    assert setup.client.post(route, headers=authored_by, json=malformed).status_code == 422
    assert setup.client.post(_route(case, "admin"), headers=branch, json=terms).status_code == 404
    forged = {
        **terms,
        "agreement_evidence_id": str(uuid4()),
        "agreement_sha256": "b" * 64,
    }
    assert setup.client.post(route, headers=authored_by, json=forged).status_code == 409
    opened = setup.client.post(route, headers=authored_by, json=terms)
    assert opened.status_code == 200, opened.text
    disclosed = opened.json()
    assert disclosed["state"] == "pending_votes" and disclosed["outstanding_minor"] == "37655"
    assert disclosed["installments"] == terms["installments"]
    assert disclosed["schedule_timezone"] == "Africa/Nairobi"
    assert disclosed["agreement_evidence_id"] == disclosed["commitment_id"]
    assert "Principal: KES 300.00" in disclosed["agreement_text"]
    assert "Interest: KES 0.00." in disclosed["agreement_text"]
    assert "Fees: KES 0.00." in disclosed["agreement_text"]
    assert "Your wallet will not be debited automatically." in disclosed["agreement_text"]
    assert sha256(disclosed["agreement_text"].encode()).hexdigest() == disclosed["agreement_sha256"]
    assert all(
        f"{item['due_date']} - KES 150.00" in disclosed["agreement_text"]
        for item in disclosed["installments"]
    )
    assert (
        disclosed["interest_minor"] == 0
        and disclosed["fees_minor"] == 0
        and not disclosed["automatic_wallet_debit"]
    )
    assert setup.client.post(route, headers=authored_by, json=terms).json() == disclosed
    assert setup.client.post(route, headers=authored_by, json=forged).status_code == 409
    commitment_id = UUID(disclosed["commitment_id"])
    client = f"/api/v1/client/grow/merry-go-round/cbo-guarantees/{commitment_id}"
    admin_view = client.replace("/client/", "/admin/")
    queue = "/api/v1/client/grow/merry-go-round/cbo-guarantee-queue"
    chair_queue = setup.client.get(queue, headers=officers[0][0])
    assert chair_queue.status_code == 200, chair_queue.text
    assert chair_queue.headers["cache-control"] == "no-store"
    assert chair_queue.json() == {
        "items": [
            {
                "commitment_id": str(commitment_id),
                "obligation_id": str(case.obligation_id),
                "principal_minor": "30000",
                "terms_sha256": disclosed["terms_sha256"],
                "state": "pending_votes",
                "office": "chairperson",
            }
        ],
        "next_after": None,
    }
    _add_recent_totp_proof(pg_engine, group_waiver.outsider[0])
    assert setup.client.get(queue, headers=group_waiver.outsider[0]).status_code == 404
    assert (
        setup.client.get(queue, headers=officers[0][0], params={"after": str(uuid4())}).status_code
        == 404
    )
    assert setup.client.get(client, headers=group_waiver.outsider[0]).status_code == 404
    assert setup.client.get(client, headers=admin).status_code == 401
    assert setup.client.get(admin_view, headers=admin).json() == disclosed
    assert setup.client.get(admin_view, headers=branch).status_code == 404
    assert setup.client.get(client, headers=officers[0][0]).headers["cache-control"] == "no-store"
    assert setup.client.post(f"{client}/agreement", headers=admin).status_code == 401
    assert setup.client.post(f"{client}/agreement", headers=officers[0][0]).status_code == 404
    assert setup.client.post(f"{client}/agreement", headers=case.actor[0]).status_code == 409
    assent = {
        "decision": "accepted",
        "terms_sha256": disclosed["terms_sha256"],
        "agreement_sha256": disclosed["agreement_sha256"],
        "wallet_pin": "123456",
    }
    assert (
        setup.client.post(f"{client}/assent", headers=officers[0][0], json=assent).status_code
        == 404
    )
    assert (
        setup.client.post(f"{client}/assent", headers=case.actor[0], json=assent).status_code == 409
    )
    last_ballot: dict[str, str] = {}
    for office, officer in zip(("chairperson", "secretary", "treasurer"), officers, strict=True):
        ballot = {
            "decision": "approved",
            "office": office,
            "terms_sha256": disclosed["terms_sha256"],
        }
        if office == "chairperson":
            assert (
                setup.client.post(f"{client}/vote", headers=case.actor[0], json=ballot).status_code
                == 404
            )
            assert (
                setup.client.post(
                    f"{client}/vote", headers=officer[0], json={**ballot, "terms_sha256": "0" * 64}
                ).status_code
                == 409
            )
            assert (
                setup.client.post(
                    f"{client}/vote", headers=officer[0], json={**ballot, "office": "treasurer"}
                ).status_code
                == 404
            )
        accepted = setup.client.post(f"{client}/vote", headers=officer[0], json=ballot)
        assert accepted.status_code == 200, accepted.text
        assert setup.client.get(queue, headers=officer[0]).json()["items"] == []
        assert (
            setup.client.get(
                queue, headers=officer[0], params={"after": str(commitment_id)}
            ).status_code
            == 404
        )
        last_ballot = ballot
    quorum = setup.client.get(client, headers=case.actor[0])
    assert quorum.status_code == 200 and quorum.json()["state"] == "awaiting_member", quorum.text
    assert (
        setup.client.post(f"{client}/vote", headers=officers[2][0], json=last_ballot).json()
        == quorum.json()
    )
    assert (
        setup.client.post(f"{client}/assent", headers=case.actor[0], json=assent).json()["error"][
            "code"
        ]
        == "mgr_cbo_guarantee_agreement_delivery_required"
    )
    delivery = setup.client.post(f"{client}/agreement", headers=case.actor[0])
    assert delivery.status_code == 200, delivery.text
    assert delivery.json()["agreement_sha256"] == disclosed["agreement_sha256"]
    assert delivery.json()["agreement_text"] == disclosed["agreement_text"]
    assert setup.client.post(f"{client}/agreement", headers=case.actor[0]).json() == delivery.json()
    other_session = _other_member_session(pg_engine, case.actor)
    other_denied = setup.client.post(f"{client}/assent", headers=other_session, json=assent)
    assert other_denied.status_code == 409
    assert other_denied.json()["error"]["code"] == "mgr_cbo_guarantee_agreement_delivery_required"
    wrong_digest = setup.client.post(
        f"{client}/assent", headers=case.actor[0], json={**assent, "agreement_sha256": "b" * 64}
    )
    assert wrong_digest.status_code == 409
    denied = setup.client.post(
        f"{client}/assent", headers=case.actor[0], json={**assent, "wallet_pin": "000000"}
    )
    assert denied.status_code == 422 and "000000" not in denied.text
    final = setup.client.post(f"{client}/assent", headers=case.actor[0], json=assent)
    assert final.status_code == 200 and final.json()["state"] == "ready_for_admin", final.text
    assert (
        setup.client.post(f"{client}/assent", headers=case.actor[0], json=assent).json()
        == final.json()
    )
    with pytest.raises(DBAPIError, match="guarantee evidence is immutable"):
        with Session(pg_engine) as session, session.begin():
            delivery_row = session.scalars(select(MerryGoRoundCboGuaranteeDelivery)).one()
            session.delete(delivery_row)
            session.flush()
    with pytest.raises(DBAPIError, match="written agreements require retention"):
        with pg_engine.begin() as connection:
            downgrade_migration_step(connection, "0163_mgr_guarantee_agreement")
    with Session(pg_engine) as session, session.begin():
        proof = session.execute(
            text("SELECT * FROM uvse_mgr_cbo_guarantee_ready(:id)"), {"id": commitment_id}
        ).one()
        assert (proof.member_id, proof.cbo_id, proof.source_wallet_id, proof.principal_minor) == (
            case.actor[1],
            setup.cbo_id,
            wallet_id,
            30_000,
        )
        assert (proof.chairperson_id, proof.secretary_id, proof.treasurer_id) == tuple(
            member[1] for member in officers
        )
        assert (
            proof.assent_audit_id
            == session.get_one(MerryGoRoundCboGuaranteeAssent, commitment_id).audit_id
        )
        assert session.scalar(select(func.count()).select_from(MerryGoRoundCboGuaranteeVote)) == 3
        assert (
            session.scalar(select(func.count()).select_from(MerryGoRoundCboGuaranteeDelivery)) == 1
        )
        assert session.scalar(select(func.count()).select_from(FinanceJournalBatch)) == before
        hold_id = create_hold(
            session,
            wallet_id=wallet_id,
            source_type="test.mgr.guarantee.ordinary_hold",
            source_id=uuid4(),
            amount_minor=20_001,
        ).id
    assert setup.client.get(client, headers=case.actor[0]).json()["state"] == "held_for_review"
    with Session(pg_engine) as session, session.begin():
        assert not _ready(session, commitment_id)
        assert release_hold(session, hold_id=hold_id)
        assert _ready(session, commitment_id)
        session.get_one(Membership, case.actor[2]).version += 1
    assert setup.client.get(client, headers=case.actor[0]).json()["state"] == "held_for_review"
    with Session(pg_engine) as session:
        assert not _ready(session, commitment_id)
        assert session.get_one(FinanceWalletBalance, wallet_id).posted_minor == 50_000
        assert session.scalar(select(func.count()).select_from(FinanceJournalBatch)) == before


def test_unfunded_legacy_assent_survives_migration_but_cannot_authorize_first_use(
    setup: Setup,
    pg_engine: Engine,
    recovery_case: RecoveryFixture,
    group_waiver: GroupFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(finance_requests, "get_settings", application.get_settings)
    case = recovery_case
    wallet_id, officers = _seed_cbo(setup, pg_engine, group_waiver)
    _run_wallet_recovery(setup, pg_engine, case)
    with pg_engine.begin() as connection:
        config = migration_config()
        config.attributes["connection"] = connection
        command.downgrade(config, "0162_collective_goal_evidence")

    commitment_id = uuid4()
    agreement_evidence_id = uuid4()
    agreement_sha256 = "a" * 64
    principal = 30_000
    body = _terms_body(principal)
    schedules = [
        {"due_date": item["due_date"], "amount_minor": int(item["amount_minor"])}
        for item in cast(list[dict[str, str]], body["installments"])
    ]
    with Session(pg_engine) as session, session.begin():
        login = _selected_login(session, case.actor)
        facts = (
            session.execute(
                text("""
                SELECT member_id, membership_id, membership_version, group_id, cbo_id, source_wallet_id,
                    source_ledger_id, savings_allocation_id, outstanding_minor
                FROM uvse_mgr_cbo_guarantee_candidate(:obligation)
            """),
                {"obligation": case.obligation_id},
            )
            .mappings()
            .one()
        )
        fields = {
            **facts,
            "id": commitment_id,
            "obligation_id": case.obligation_id,
            "revision": 1,
            "principal_minor": principal,
            "installments": schedules,
            "agreement_evidence_id": agreement_evidence_id,
            "agreement_sha256": agreement_sha256,
            "proposer_id": case.actor[1],
            "proposer_audience": "client",
            "proposer_assignment_id": None,
        }
        terms_sha256 = session.execute(
            text("SELECT uvse_mgr_cbo_guarantee_digest(CAST(:payload AS jsonb))"),
            {"payload": json.dumps(fields, default=str)},
        ).scalar_one()
        audit = append_audit(
            session,
            actor_type="user",
            actor_id=case.actor[1],
            action="finance.contribution.mgr.cbo_guarantee_proposed",
            resource_type="mgr_cbo_guarantee_commitment",
            resource_id=commitment_id,
            scope_id=setup.cbo_id,
            request_id=uuid4(),
            outcome="success",
            details={
                "state": "proposed",
                "terms_sha256": f"sha256:{terms_sha256}",
                "amount_minor": principal,
            },
        )
        session.add(
            MerryGoRoundCboGuaranteeCommitment(
                **fields,
                terms_sha256=terms_sha256,
                proposer_session_id=login.id,
                proposed_at=session.execute(select(func.clock_timestamp())).scalar_one(),
                audit_id=audit.id,
            )
        )
    path = f"/api/v1/client/grow/merry-go-round/cbo-guarantees/{commitment_id}"
    for office, officer in zip(("chairperson", "secretary", "treasurer"), officers, strict=True):
        vote = setup.client.post(
            f"{path}/vote",
            headers=officer[0],
            json={"office": office, "decision": "approved", "terms_sha256": terms_sha256},
        )
        assert vote.status_code == 200, vote.text
    with Session(pg_engine) as session, session.begin():
        audit = append_audit(
            session,
            actor_type="user",
            actor_id=case.actor[1],
            action="finance.contribution.mgr.cbo_guarantee_assent",
            resource_type="mgr_cbo_guarantee_commitment",
            resource_id=commitment_id,
            scope_id=setup.cbo_id,
            request_id=uuid4(),
            outcome="success",
            details={
                "state": "accepted",
                "terms_sha256": f"sha256:{terms_sha256}",
                "amount_minor": principal,
            },
        )
        session.add(
            MerryGoRoundCboGuaranteeAssent(
                commitment_id=commitment_id,
                member_id=case.actor[1],
                session_id=_selected_login(session, case.actor).id,
                decision="accepted",
                terms_sha256=terms_sha256,
                decided_at=session.execute(select(func.clock_timestamp())).scalar_one(),
                audit_id=audit.id,
            )
        )
        session.flush()
        assert _ready(session, commitment_id)
        journal_count = session.scalar(select(func.count()).select_from(FinanceJournalBatch))

    with pg_engine.begin() as connection:
        config = migration_config()
        config.attributes["connection"] = connection
        command.upgrade(config, "head")
    with pytest.raises(
        DBAPIError, match="Unposted MGR CBO guarantees require the written agreement"
    ):
        with pg_engine.begin() as connection:
            downgrade_migration_step(connection, "0163_mgr_guarantee_agreement")
    view = setup.client.get(path, headers=case.actor[0])
    assert view.status_code == 200, view.text
    assert view.json()["state"] == "held_for_review"
    assert view.json()["agreement_text"] is None
    assert setup.client.post(f"{path}/agreement", headers=case.actor[0]).status_code == 409
    old_proposal = {
        **body,
        "agreement_evidence_id": str(agreement_evidence_id),
        "agreement_sha256": agreement_sha256,
    }
    assert (
        setup.client.post(_route(case), headers=case.actor[0], json=old_proposal).json()
        == view.json()
    )
    replay = setup.client.post(
        f"{path}/assent",
        headers=case.actor[0],
        json={"decision": "accepted", "wallet_pin": "123456", "terms_sha256": terms_sha256},
    )
    assert replay.status_code == 200 and replay.json() == view.json()
    admin, _ = kyc_reviewer(pg_engine, role="cbo_admin", organization_id=setup.cbo_id, kind="cbo")
    _add_recent_totp_proof(pg_engine, admin)
    first_use = setup.client.post(
        f"{path.replace('/client/', '/admin/')}/use",
        headers=admin,
        json={"terms_sha256": terms_sha256},
    )
    assert first_use.status_code == 409, first_use.text
    assert first_use.json()["error"]["code"] == "mgr_cbo_guarantee_terms_not_ready"
    revised = setup.client.post(
        _route(case),
        headers=case.actor[0],
        json={**body, "expected_revision": 1},
    )
    assert revised.status_code == 200, revised.text
    assert revised.json()["agreement_text"] is not None
    assert revised.json()["state"] == "pending_votes"
    with Session(pg_engine) as session:
        assert not _ready(session, commitment_id)
        assert session.get_one(FinanceWalletBalance, wallet_id).posted_minor == 50_000
        assert (
            session.scalar(select(func.count()).select_from(FinanceJournalBatch)) == journal_count
        )


def test_conflicted_cbo_office_has_no_substitute_or_member_assent(
    setup: Setup, pg_engine: Engine, recovery_case: RecoveryFixture, group_waiver: GroupFixture
) -> None:
    case = recovery_case
    _, officers = _seed_cbo(setup, pg_engine, group_waiver)
    _run_wallet_recovery(setup, pg_engine, case)
    opened = setup.client.post(_route(case), headers=case.actor[0], json=_terms_body())
    assert opened.status_code == 200, opened.text
    disclosure = opened.json()
    commitment_id = UUID(disclosure["commitment_id"])
    client = f"/api/v1/client/grow/merry-go-round/cbo-guarantees/{commitment_id}"
    with Session(pg_engine) as session, session.begin():
        person = VerifiedPerson(verification_method="manual_photo_id")
        session.add(person)
        session.flush()
        for actor in (officers[0], case.actor):
            session.add(IdentityPersonBinding(person_id=person.id, identity_id=actor[1]))
    vote = {
        "decision": "approved",
        "office": "chairperson",
        "terms_sha256": disclosure["terms_sha256"],
    }
    blocked = setup.client.post(f"{client}/vote", headers=officers[0][0], json=vote)
    assert blocked.status_code == 403, blocked.text
    assert blocked.json()["error"]["code"] == "mgr_cbo_guarantee_independent_office_required"
    substitute = setup.client.post(f"{client}/vote", headers=group_waiver.outsider[0], json=vote)
    assert substitute.status_code == 404, substitute.text
    for office, officer in zip(("secretary", "treasurer"), officers[1:], strict=True):
        accepted = setup.client.post(
            f"{client}/vote", headers=officer[0], json={**vote, "office": office}
        )
        assert accepted.status_code == 200, accepted.text
    pending = setup.client.get(client, headers=case.actor[0])
    assert pending.status_code == 200 and pending.json()["state"] == "pending_votes", pending.text
    assert (
        setup.client.post(
            f"{client}/assent",
            headers=case.actor[0],
            json={
                "decision": "accepted",
                "terms_sha256": disclosure["terms_sha256"],
                "wallet_pin": "123456",
            },
        ).status_code
        == 409
    )
    with Session(pg_engine) as session:
        assert not _ready(session, commitment_id)
        assert session.scalar(select(func.count()).select_from(MerryGoRoundCboGuaranteeVote)) == 2
        assert session.get(MerryGoRoundCboGuaranteeAssent, commitment_id) is None
    with pytest.raises(DBAPIError, match="guarantee evidence is immutable"):
        with Session(pg_engine) as session, session.begin():
            session.get_one(MerryGoRoundCboGuaranteeCommitment, commitment_id).principal_minor += 1
            session.flush()


@pytest.mark.parametrize(
    "savings_condition", ["insufficient", "sufficient", "prior_application", "unreconciled"]
)
def test_cbo_guarantee_covers_only_verified_uncovered_principal(
    setup: Setup,
    pg_engine: Engine,
    recovery_case: RecoveryFixture,
    group_waiver: GroupFixture,
    savings_condition: Literal["insufficient", "sufficient", "prior_application", "unreconciled"],
) -> None:
    case = recovery_case
    wallet_id, _ = _seed_cbo(setup, pg_engine, group_waiver)
    saved_minor = 40_000 if savings_condition == "sufficient" else 5000
    with Session(pg_engine) as session, session.begin():
        _fund_synthetic_personal_wallet(
            session, identity_id=case.actor[1], amount_minor=saved_minor
        )
    funded = setup.client.post(
        "/api/v1/client/finance/personal-savings/funding",
        headers=_key(case.actor),
        json={"amount_minor": saved_minor, "wallet_pin": "123456"},
    )
    assert funded.status_code == 201, funded.text
    _run_wallet_recovery(setup, pg_engine, case)
    with Session(pg_engine) as session:
        savings_id = session.scalars(
            select(FinanceSavingsAccount.id).where(
                FinanceSavingsAccount.owner_identity_id == case.actor[1]
            )
        ).one()
    if savings_condition == "unreconciled":
        with Session(pg_engine) as session, session.begin():
            savings = session.get_one(FinanceSavingsAccount, savings_id)
            cash = ensure_account(
                session,
                code="test:mgr:guarantee:cash",
                name="Synthetic CBO wallet cash",
                account_type="asset",
                normal_side="debit",
            )
            audit = append_audit(
                session,
                actor_type="system",
                action="test.mgr.guarantee.historical_adjustment",
                resource_type="finance_savings_account",
                resource_id=savings_id,
                request_id=uuid4(),
                outcome="success",
            )
            post_journal(
                session,
                source_type="test.mgr.guarantee.historical_adjustment",
                source_id=uuid4(),
                audit_record_id=audit.id,
                lines=(
                    JournalLine(cash, "debit", 1),
                    JournalLine(savings.ledger_account_id, "credit", 1),
                ),
            )
    else:
        requested = _terms(savings_id, amount=3500)
        notice = setup.client.post(
            f"{_path(case)}/notices", headers=_key(case.actor), json=requested
        )
        assert notice.status_code == 201, notice.text
        disclosed = notice.json()
        inbox = (
            f"/api/v1/client/grow/merry-go-round/savings-recovery-notices/{disclosed['inbox_id']}"
        )
        assert setup.client.post(f"{inbox}/observe", headers=case.actor[0]).status_code == 200
        _committed_grace_elapsed(
            pg_engine, UUID(disclosed["notice_id"]), UUID(disclosed["inbox_id"])
        )
        granted = setup.client.post(
            f"{inbox}/mandate",
            headers=_key(case.actor),
            json={
                **requested,
                "accept_terms": True,
                "terms_digest": disclosed["terms_digest"],
                "wallet_pin": "123456",
            },
        )
        assert granted.status_code == 201, granted.text
        if savings_condition == "prior_application":
            assert run_mgr_savings_recovery(pg_engine, application.get_settings(), limit=10) == 1
        else:
            declined = setup.client.post(
                f"{inbox}/mandate/revoke",
                headers=_key(case.actor),
                json={"terms_digest": disclosed["terms_digest"], "wallet_pin": "123456"},
            )
            assert declined.status_code == 200, declined.text
            assert run_mgr_savings_recovery(pg_engine, application.get_settings(), limit=10) == 0

    with Session(pg_engine) as session:
        before = session.scalar(select(func.count()).select_from(FinanceJournalBatch))
    if savings_condition in {"sufficient", "unreconciled"}:
        blocked = setup.client.post(_route(case), headers=case.actor[0], json=_terms_body(1_000))
        assert blocked.status_code == 409, blocked.text
        assert blocked.json()["error"]["code"] == "mgr_cbo_guarantee_source_not_ready"
        with Session(pg_engine) as session:
            assert (
                session.scalar(select(func.count()).select_from(MerryGoRoundCboGuaranteeCommitment))
                == 0
            )
    else:
        # 37,655 - 5,000 and 34,155 - 1,500 yield the same guarantee ceiling.
        blocked = setup.client.post(_route(case), headers=case.actor[0], json=_terms_body(32_656))
        assert blocked.status_code == 409, blocked.text
        valid = setup.client.post(_route(case), headers=case.actor[0], json=_terms_body(32_655))
        assert valid.status_code == 200, valid.text
        assert valid.json()["principal_minor"] == "32655"
        assert valid.json()["outstanding_minor"] == (
            "34155" if savings_condition == "prior_application" else "37655"
        )
    with Session(pg_engine) as session:
        if savings_condition == "unreconciled":
            with pytest.raises(
                ValueError, match="finance_personal_savings_reconciliation_required"
            ):
                read_personal_savings_position(session, owner_identity_id=case.actor[1])
        else:
            assert read_personal_savings_position(
                session, owner_identity_id=case.actor[1]
            ).principal_minor == (1500 if savings_condition == "prior_application" else saved_minor)
        assert session.get_one(FinanceWalletBalance, wallet_id).posted_minor == 50_000
        assert session.scalar(select(func.count()).select_from(FinanceJournalBatch)) == before
