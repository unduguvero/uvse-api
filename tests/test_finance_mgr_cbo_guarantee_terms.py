"""Non-posting CBO guarantee governance for a real overdue MGR obligation."""

from datetime import UTC, datetime, timedelta
from typing import Literal
from uuid import UUID, uuid4
from zoneinfo import ZoneInfo

import pytest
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

from uvse_api.api.journeys import application
from uvse_api.api.journeys.finance_mgr_recovery_notice_worker import run_mgr_recovery_notices
from uvse_api.api.journeys.finance_mgr_savings_recovery_worker import run_mgr_savings_recovery
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.holds.service import create_hold, release_hold
from uvse_api.domains.finance.ledger.models import FinanceJournalBatch
from uvse_api.domains.finance.ledger.service import JournalLine, ensure_account, post_journal
from uvse_api.domains.finance.merry_go_round.cbo_guarantee_models import (
    MerryGoRoundCboGuaranteeAssent,
    MerryGoRoundCboGuaranteeCommitment,
    MerryGoRoundCboGuaranteeVote,
)
from uvse_api.domains.finance.savings.models import FinanceSavingsAccount
from uvse_api.domains.finance.savings.personal import read_personal_savings_position
from uvse_api.domains.finance.wallets.models import FinanceWalletBalance
from uvse_api.domains.finance.wallets.service import ensure_organization_wallet
from uvse_api.domains.iam.persons.models import IdentityPersonBinding, VerifiedPerson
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
        "agreement_evidence_id": str(uuid4()),
        "agreement_sha256": "a" * 64,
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
    opened = setup.client.post(route, headers=authored_by, json=terms)
    assert opened.status_code == 200, opened.text
    disclosed = opened.json()
    assert disclosed["state"] == "pending_votes" and disclosed["outstanding_minor"] == "37655"
    assert disclosed["installments"] == terms["installments"]
    assert disclosed["schedule_timezone"] == "Africa/Nairobi"
    assert (
        disclosed["interest_minor"] == 0
        and disclosed["fees_minor"] == 0
        and not disclosed["automatic_wallet_debit"]
    )
    assert setup.client.post(route, headers=authored_by, json=terms).json() == disclosed
    assert (
        setup.client.post(
            route, headers=authored_by, json={**terms, "agreement_sha256": "b" * 64}
        ).status_code
        == 409
    )
    commitment_id = UUID(disclosed["commitment_id"])
    client = f"/api/v1/client/grow/merry-go-round/cbo-guarantees/{commitment_id}"
    admin_view = client.replace("/client/", "/admin/")
    assert setup.client.get(client, headers=group_waiver.outsider[0]).status_code == 404
    assert setup.client.get(client, headers=admin).status_code == 401
    assert setup.client.get(admin_view, headers=admin).json() == disclosed
    assert setup.client.get(admin_view, headers=branch).status_code == 404
    assert setup.client.get(client, headers=officers[0][0]).headers["cache-control"] == "no-store"
    assent = {
        "decision": "accepted",
        "terms_sha256": disclosed["terms_sha256"],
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
        last_ballot = ballot
    quorum = setup.client.get(client, headers=case.actor[0])
    assert quorum.status_code == 200 and quorum.json()["state"] == "awaiting_member", quorum.text
    assert (
        setup.client.post(f"{client}/vote", headers=officers[2][0], json=last_ballot).json()
        == quorum.json()
    )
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
