"""Exercise three-seat scoped waivers without touching provider rails."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from hmac import digest
from secrets import token_urlsafe
from threading import Barrier
from time import monotonic, sleep
from uuid import UUID, uuid4

import pytest
from conftest import migration_config
from sqlalchemy import Engine, func, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session
from test_finance_lending_api import _add_recent_totp_proof
from test_signup_http import (
    Setup,
    _fund_synthetic_personal_wallet,
    _seed_contribution_client_member,
)
from test_signup_http import setup as setup

from alembic import command
from uvse_api.api.journeys import application, finance_requests
from uvse_api.api.journeys.finance_group_penalties import run_group_penalty_assessments
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.domains.finance.contribution_programs.models import (
    ContributionCycle,
    ContributionCycleParticipation,
    ContributionParticipation,
    ContributionProgram,
)
from uvse_api.domains.finance.contributions.group_governance_models import (
    FinanceGroupGovernanceVote,
    FinanceGroupPenaltyResolution,
    FinanceGroupPenaltyWaiver,
)
from uvse_api.domains.finance.contributions.models import FinanceGroupPenaltyPayment
from uvse_api.domains.finance.ledger.models import FinanceJournalBatch
from uvse_api.domains.finance.wallets.models import FinanceWalletBalance
from uvse_api.domains.iam.credentials.passwords import hash_password
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.persons.models import IdentityPersonBinding, VerifiedPerson
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.iam.wallet_pin.models import WalletPin
from uvse_api.domains.organizations.models import ExecutiveAppointment, Membership, Organization
from uvse_api.infrastructure.outbox.models import OutboxEvent

type Member = tuple[dict[str, str], UUID, UUID]


@dataclass(frozen=True, slots=True)
class GroupFixture:
    group_id: UUID
    proposer: Member
    beneficiary: Member
    treasurer: Member
    replacement_one: Member
    replacement_two: Member
    outsider: Member
    observer: Member
    assessment_id: UUID
    wallet_id: UUID

    @property
    def path(self) -> str:
        return f"/api/v1/client/finance/groups/{self.group_id}/penalty-waivers"

    @property
    def payment_path(self) -> str:
        return f"/api/v1/client/finance/group-penalties/{self.assessment_id}/pay"


def _key(member: Member) -> dict[str, str]:
    return {**member[0], "Idempotency-Key": token_urlsafe(24)}


@pytest.fixture
def group_waiver(setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch) -> GroupFixture:
    monkeypatch.setattr(finance_requests, "get_settings", lambda: application.get_settings())
    roles = ("proposer", "beneficiary", "treasurer", "replacement-one", "replacement-two")
    members = [
        _seed_contribution_client_member(
            setup,
            pg_engine,
            group_id=setup.group_id,
            email=f"waiver-{role}@example.test",
        )
        for role in roles
    ]
    outsider = _seed_contribution_client_member(
        setup, pg_engine, email="waiver-outsider@example.test"
    )
    observer = _seed_contribution_client_member(
        setup, pg_engine, group_id=setup.group_id, email="waiver-observer@example.test"
    )
    for member in members:
        _add_recent_totp_proof(pg_engine, member[0])
    proposer, beneficiary, treasurer, first, second = members
    now = datetime.now(UTC)
    with Session(pg_engine) as session, session.begin():
        for office, member in zip(
            ("chairperson", "secretary", "treasurer"), members[:3], strict=True
        ):
            session.add(
                ExecutiveAppointment(
                    membership_id=member[2],
                    member_user_id=member[1],
                    organization_id=setup.group_id,
                    organization_kind="group",
                    office=office,
                    state="active",
                    appointed_by=proposer[1],
                    appointed_at=now - timedelta(seconds=1),
                )
            )
        pin_digest = digest(
            b"p" * 64, b"uvse.wallet-pin.v1\0" + beneficiary[1].bytes + b"\0" + b"123456", "sha256"
        ).hex()
        session.add(
            WalletPin(
                user_id=beneficiary[1],
                password_hash=hash_password(pin_digest),
                pepper_version="v1",
                revision=1,
                failed_attempts=0,
            )
        )
        wallet_id = _fund_synthetic_personal_wallet(
            session, identity_id=beneficiary[1], amount_minor=25_000
        )
        program = ContributionProgram(
            owner_type="organization",
            owner_organization_id=setup.group_id,
            scope_organization_id=setup.group_id,
            initiator_identity_id=proposer[1],
            program_type="merry_go_round",
            funding_mode="rotation",
            title="Synthetic waiver",
            beneficiary_type="organization",
            beneficiary_organization_id=setup.group_id,
            state="active",
        )
        session.add(program)
        session.flush()
        cycle = ContributionCycle(
            program_id=program.id,
            cycle_number=1,
            program_version=program.version,
            target_minor=50_000,
            state="active",
            starts_at=now - timedelta(days=3),
            due_at=now - timedelta(days=2),
        )
        session.add(cycle)
        session.flush()
        participant = ContributionParticipation(
            program_id=program.id,
            target_type="member",
            identity_id=beneficiary[1],
            state="approved",
            assigned_minor=50_000,
        )
        session.add(participant)
        session.flush()
        enrollment = ContributionCycleParticipation(
            cycle_id=cycle.id,
            participation_id=participant.id,
            assigned_minor=50_000,
            state="enrolled",
        )
        session.add(enrollment)
        session.flush()
        assessment_id = enrollment.id
    assert run_group_penalty_assessments(pg_engine, limit=10) == 1
    return GroupFixture(
        setup.group_id,
        proposer,
        beneficiary,
        treasurer,
        first,
        second,
        outsider,
        observer,
        assessment_id,
        wallet_id,
    )


def _propose(
    setup: Setup,
    group: GroupFixture,
    *,
    reason: str = "Approved synthetic event exception",
) -> tuple[str, dict[str, str]]:
    request = {
        "assessment_id": str(group.assessment_id),
        "expected_amount_minor": 10_000,
        "reason": reason,
    }
    headers = _key(group.proposer)
    response = setup.client.post(group.path, json=request, headers=headers)
    assert response.status_code == 201, response.text
    result = response.json()
    assert result["state"] == "pending" and "reason" not in result
    assert setup.client.post(group.path, json=request, headers=headers).json() == result
    assert (
        setup.client.post(
            group.path, json={**request, "reason": "Changed terms"}, headers=headers
        ).status_code
        == 409
    )
    assert (
        setup.client.post(group.path, json=request, headers=_key(group.outsider)).status_code == 404
    )
    return f"{group.path}/{result['case_id']}", {"terms_digest": result["terms_digest"]}


def _add_second_assessment(group: GroupFixture, pg_engine: Engine) -> None:
    now = datetime.now(UTC)
    with Session(pg_engine) as session, session.begin():
        program = session.scalars(
            select(ContributionProgram).where(
                ContributionProgram.owner_organization_id == group.group_id,
                ContributionProgram.title == "Synthetic waiver",
            )
        ).one()
        participant = session.scalars(
            select(ContributionParticipation).where(
                ContributionParticipation.program_id == program.id,
                ContributionParticipation.identity_id == group.beneficiary[1],
            )
        ).one()
        cycle = ContributionCycle(
            program_id=program.id,
            cycle_number=2,
            program_version=program.version,
            target_minor=50_000,
            state="active",
            starts_at=now - timedelta(days=3),
            due_at=now - timedelta(days=2),
        )
        session.add(cycle)
        session.flush()
        session.add(
            ContributionCycleParticipation(
                cycle_id=cycle.id,
                participation_id=participant.id,
                assigned_minor=50_000,
                state="enrolled",
            )
        )
    assert run_group_penalty_assessments(pg_engine, limit=10) == 1


@pytest.mark.postgres
def test_waiver_discovery_is_bounded_scoped_and_omits_private_case_reason(
    setup: Setup, group_waiver: GroupFixture
) -> None:
    group = group_waiver
    first_path, _ = _propose(setup, group)
    second_path, _ = _propose(setup, group, reason="A separate synthetic exception")

    first_page = setup.client.get(f"{group.path}?limit=1", headers=group.observer[0])
    assert first_page.status_code == 200, first_page.text
    assert first_page.headers["Cache-Control"] == "no-store"
    first = first_page.json()
    assert len(first["items"]) == 1 and first["next_before"]
    item = first["items"][0]
    assert item["state"] == "pending"
    assert item["available_offices"] == ["chairperson", "secretary"]
    assert item["assessment_id"] == str(group.assessment_id)
    assert "reason" not in item and "member_id" not in item

    second_page = setup.client.get(
        f"{group.path}?limit=1&before={first['next_before']}", headers=group.observer[0]
    )
    assert second_page.status_code == 200, second_page.text
    second = second_page.json()
    assert len(second["items"]) == 1 and second["next_before"] is None
    assert second["items"][0]["case_id"] != item["case_id"]
    for case_path in (first_path, second_path):
        detail = setup.client.get(case_path, headers=group.observer[0])
        assert detail.status_code == 200, detail.text
        assert detail.json()["reason"]

    hidden_anchor = setup.client.get(f"{group.path}?before={uuid4()}", headers=group.observer[0])
    assert hidden_anchor.status_code == 422
    assert setup.client.get(group.path, headers=group.outsider[0]).status_code == 404


@pytest.mark.postgres
def test_waiver_assessment_reference_list_is_executive_only_and_revalidates_cursors(
    setup: Setup, pg_engine: Engine, group_waiver: GroupFixture
) -> None:
    group = group_waiver
    _add_second_assessment(group, pg_engine)
    path = f"{group.path}/assessments"

    first_page = setup.client.get(f"{path}?limit=1", headers=group.proposer[0])
    assert first_page.status_code == 200, first_page.text
    assert first_page.headers["Cache-Control"] == "no-store"
    first = first_page.json()
    assert len(first["items"]) == 1 and first["next_before"]
    assert set(first["items"][0]) == {"assessment_id", "amount_minor", "assessed_at"}
    cursor = first["items"][0]["assessment_id"]
    assert first["next_before"] == cursor

    second_page = setup.client.get(f"{path}?limit=1&before={cursor}", headers=group.proposer[0])
    assert second_page.status_code == 200, second_page.text
    assert len(second_page.json()["items"]) == 1
    assert second_page.json()["items"][0]["assessment_id"] != cursor
    assert second_page.json()["next_before"] is None

    invalid_foreign_cursor = setup.client.get(f"{path}?before={uuid4()}", headers=group.proposer[0])
    assert invalid_foreign_cursor.status_code == 422
    foreign_group_scope = setup.client.get(
        f"/api/v1/client/finance/groups/{setup.cbo_id}/penalty-waivers/assessments"
        f"?before={group.assessment_id}",
        headers=group.proposer[0],
    )
    assert foreign_group_scope.status_code == 404
    assert setup.client.get(path, headers=group.observer[0]).status_code == 403
    assert setup.client.get(path, headers=group.outsider[0]).status_code == 404

    settled = setup.client.post(
        f"/api/v1/client/finance/group-penalties/{cursor}/pay",
        json={"wallet_pin": "123456"},
        headers=_key(group.beneficiary),
    )
    assert settled.status_code == 201, settled.text
    stale_cursor = setup.client.get(f"{path}?before={cursor}", headers=group.proposer[0])
    assert stale_cursor.status_code == 422
    remaining = setup.client.get(path, headers=group.proposer[0])
    assert remaining.status_code == 200, remaining.text
    assert cursor not in {item["assessment_id"] for item in remaining.json()["items"]}


@pytest.mark.postgres
def test_waiver_assessment_reference_list_excludes_pending_waivers(
    setup: Setup, group_waiver: GroupFixture
) -> None:
    group = group_waiver
    path = f"{group.path}/assessments"
    assert len(setup.client.get(path, headers=group.proposer[0]).json()["items"]) == 1

    _propose(setup, group)
    pending = setup.client.get(path, headers=group.treasurer[0])
    assert pending.status_code == 200, pending.text
    assert pending.json()["items"] == []


@pytest.mark.postgres
def test_waiver_assessment_reference_list_is_sandbox_gated(
    setup: Setup, group_waiver: GroupFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    group = group_waiver
    hosted_settings = application.get_settings().model_copy(
        update={"environment": "staging", "database_url": None}
    )
    monkeypatch.setattr(application, "get_settings", lambda: hosted_settings)
    disabled = setup.client.get(f"{group.path}/assessments", headers=group.proposer[0])
    assert disabled.status_code == 503
    assert disabled.json()["error"]["code"] == "finance_group_penalty_waiver_disabled"


@pytest.mark.postgres
@pytest.mark.parametrize("expiry_source", ["membership", "session"])
def test_waiver_reason_requires_current_authority_after_membership_lock(
    setup: Setup, pg_engine: Engine, group_waiver: GroupFixture, expiry_source: str
) -> None:
    path, _ = _propose(setup, group_waiver)
    headers, identity_id, membership_id = group_waiver.replacement_one
    assert setup.client.get(path, headers=headers).status_code == 200
    with Session(pg_engine) as session, session.begin():
        now: datetime = session.execute(select(func.clock_timestamp())).scalar_one()
        expires_at = now + timedelta(seconds=4)
        if expiry_source == "membership":
            membership = session.get(Membership, membership_id)
            assert membership is not None
            membership.expires_at = expires_at
        else:
            identity_session = session.scalars(
                select(IdentitySession).where(IdentitySession.user_id == identity_id)
            ).one()
            identity_session.expires_at = expires_at

    with ThreadPoolExecutor(max_workers=1) as executor:
        with pg_engine.begin() as connection:
            connection.execute(
                select(Membership.id).where(Membership.id == membership_id).with_for_update()
            ).scalar_one()
            pending = executor.submit(setup.client.get, path, headers=headers)
            timeout_at = monotonic() + 3
            while monotonic() < timeout_at:
                connection.execute(text("SELECT pg_stat_clear_snapshot()"))
                blocked = connection.execute(
                    text(
                        "SELECT EXISTS (SELECT FROM pg_stat_activity "
                        "WHERE datname = current_database() AND wait_event_type = 'Lock' "
                        "AND query LIKE '%uvse_membership%' AND query LIKE '%FOR SHARE%')"
                    )
                ).scalar_one()
                if blocked:
                    break
                assert not pending.done()
                sleep(0.02)
            else:
                pytest.fail("Waiver review did not wait on the selected membership lock")
            remaining = (expires_at - datetime.now(UTC)).total_seconds()
            if remaining > 0:
                sleep(remaining + 0.02)
        denied = pending.result(timeout=10)
    assert denied.status_code in {401, 403, 404}
    assert "reason" not in denied.json()


@pytest.mark.postgres
def test_waiver_requires_three_current_independent_group_seats(
    setup: Setup, pg_engine: Engine, group_waiver: GroupFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    group = group_waiver
    with monkeypatch.context() as hosted:
        hosted_settings = application.get_settings().model_copy(
            update={"environment": "staging", "database_url": None}
        )
        hosted.setattr(application, "get_settings", lambda: hosted_settings)
        disabled = setup.client.post(
            group.path,
            headers=_key(group.proposer),
            json={
                "assessment_id": str(group.assessment_id),
                "expected_amount_minor": 10_000,
                "reason": "Synthetic disabled route check",
            },
        )
        assert disabled.status_code == 503
        assert disabled.json()["error"]["code"] == "finance_group_penalty_waiver_disabled"
    path, terms = _propose(setup, group)
    other_path, _ = _propose(setup, group, reason="A second synthetic exception")
    assert setup.client.get(path, headers=group.outsider[0]).status_code == 404
    observer = setup.client.get(path, headers=group.observer[0])
    assert (
        observer.status_code == 200
        and observer.json()["reason"] == "Approved synthetic event exception"
    )

    assert setup.client.get(path, headers=group.replacement_one[0]).json()["available_offices"] == [
        "chairperson",
        "secretary",
    ]
    chair = {**terms, "office": "chairperson", "approve": True}
    treasurer_only = setup.client.get(path, headers=group.treasurer[0])
    assert treasurer_only.status_code == 200, treasurer_only.text
    assert treasurer_only.json()["available_offices"] == ["treasurer"]
    reserve = setup.client.post(f"{path}/approve", json=chair, headers=_key(group.treasurer))
    assert reserve.status_code == 403
    assert reserve.json()["error"]["code"] == "finance_group_waiver_seat_denied"
    with Session(pg_engine) as session, session.begin():
        chair_id = session.scalars(
            select(ExecutiveAppointment.id).where(
                ExecutiveAppointment.organization_id == group.group_id,
                ExecutiveAppointment.office == "chairperson",
            )
        ).one()
        case_id = UUID(path.rsplit("/", 1)[-1])
        with (
            pytest.raises(DBAPIError, match="Invalid Group governance vote evidence"),
            session.begin_nested(),
        ):
            audit = append_audit(
                session,
                actor_type="user",
                actor_id=group.treasurer[1],
                action="finance.contribution.mgr.penalty_waiver_approved",
                resource_type="finance_group_governance_case",
                resource_id=case_id,
                scope_id=group.group_id,
                outcome="success",
                request_id=uuid4(),
                details={"terms_sha256": f"sha256:{terms['terms_digest']}"},
            )
            session.add(
                FinanceGroupGovernanceVote(
                    case_id=case_id,
                    office="chairperson",
                    office_appointment_id=chair_id,
                    voter_id=group.treasurer[1],
                    voter_membership_id=group.treasurer[2],
                    voter_person_key=group.treasurer[1],
                    audit_record_id=audit.id,
                    approved_at=datetime.now(UTC),
                )
            )
            session.flush()
    secretary = {**chair, "office": "secretary"}
    treasurer = {**chair, "office": "treasurer"}
    for member in (group.proposer, group.beneficiary):
        assert (
            setup.client.post(f"{path}/approve", json=chair, headers=_key(member)).status_code
            == 403
        )
    assert (
        setup.client.post(
            f"{path}/approve", json=treasurer, headers=_key(group.replacement_one)
        ).status_code
        == 403
    )
    assert (
        setup.client.post(
            f"{path}/approve", json={**chair, "approve": 1}, headers=_key(group.replacement_one)
        ).status_code
        == 422
    )
    assert (
        setup.client.post(
            f"{path}/approve",
            json={**chair, "terms_digest": "1" * 64},
            headers=_key(group.replacement_one),
        ).status_code
        == 409
    )
    first_key = _key(group.replacement_one)
    vote_one = setup.client.post(f"{path}/approve", json=chair, headers=first_key)
    assert vote_one.status_code == 200, vote_one.text
    assert vote_one.json()["approved_offices"] == ["chairperson"]
    assert (
        setup.client.get(path, headers=group.replacement_one[0]).json()["available_offices"] == []
    )
    assert setup.client.get(path, headers=group.observer[0]).json()["available_offices"] == [
        "secretary"
    ]
    assert (
        setup.client.post(f"{path}/approve", json=chair, headers=first_key).json()
        == vote_one.json()
    )
    duplicate = setup.client.post(
        f"{path}/approve", json=secretary, headers=_key(group.replacement_one)
    )
    assert duplicate.status_code == 409
    assert duplicate.json()["error"]["code"] == "finance_group_waiver_duplicate_person"
    voted = setup.client.post(
        f"{path}/approve", json=secretary, headers=_key(group.replacement_two)
    )
    assert voted.status_code == 200 and voted.json()["state"] == "pending", voted.text
    assert setup.client.get(path, headers=group.beneficiary[0]).json()["waived_at"] is None
    denied = setup.client.get(path, headers=group.observer[0])
    assert denied.status_code == 404 and "reason" not in denied.json()
    assert setup.client.get(other_path, headers=group.observer[0]).status_code == 200
    case_id = UUID(path.rsplit("/", 1)[-1])
    with Session(pg_engine) as session, session.begin():
        with (
            pytest.raises(DBAPIError, match="requires three scoped approvals"),
            session.begin_nested(),
        ):
            audit = append_audit(
                session,
                actor_type="user",
                actor_id=group.replacement_one[1],
                action="finance.contribution.mgr.penalty_waived",
                resource_type="finance_group_governance_case",
                resource_id=case_id,
                scope_id=group.group_id,
                outcome="success",
                request_id=uuid4(),
                details={"terms_sha256": f"sha256:{terms['terms_digest']}"},
            )
            session.add(
                FinanceGroupPenaltyWaiver(
                    assessment_id=group.assessment_id,
                    case_id=case_id,
                    audit_record_id=audit.id,
                    waived_at=datetime.now(UTC),
                )
            )
            session.flush()

    final_key = _key(group.treasurer)
    waived = setup.client.post(f"{path}/approve", json=treasurer, headers=final_key)
    assert waived.status_code == 200, waived.text
    receipt = waived.json()
    assert receipt["state"] == "waived" and receipt["waived_at"]
    assert receipt["approved_offices"] == ["chairperson", "secretary", "treasurer"]
    assert setup.client.post(f"{path}/approve", json=treasurer, headers=final_key).json() == receipt
    for private_path in (path, other_path):
        denied = setup.client.get(private_path, headers=group.observer[0])
        assert denied.status_code == 404 and "reason" not in denied.json()
    assert setup.client.get(other_path, headers=group.proposer[0]).json()["state"] == "superseded"
    assert setup.client.get(path, headers=group.replacement_one[0]).json()["state"] == "waived"
    owner = setup.client.get("/api/v1/client/finance/group-penalties", headers=group.beneficiary[0])
    item = owner.json()["items"][0]
    assert item["waived_at"] == receipt["waived_at"] and item["journal_batch_id"] is None
    rejected = setup.client.post(
        group.payment_path, json={"wallet_pin": "123456"}, headers=_key(group.beneficiary)
    )
    assert rejected.status_code == 409, rejected.text
    assert rejected.json()["error"]["code"] == "finance_group_penalty_already_waived"

    with Session(pg_engine) as session, session.begin():
        balance = session.get(FinanceWalletBalance, group.wallet_id)
        assert balance is not None and balance.posted_minor == 25_000
        assert session.get(FinanceGroupPenaltyPayment, group.assessment_id) is None
        resolution = session.get(FinanceGroupPenaltyResolution, group.assessment_id)
        waiver = session.get(FinanceGroupPenaltyWaiver, group.assessment_id)
        assert resolution is not None and resolution.kind == "waived" and waiver is not None
        assert (
            session.scalar(
                select(func.count())
                .select_from(AuditRecord)
                .where(AuditRecord.resource_id == waiver.case_id)
            )
            == 5
        )
        assert (
            session.scalar(
                select(func.count())
                .select_from(OutboxEvent)
                .where(OutboxEvent.resource_id == waiver.case_id)
            )
            == 5
        )
        assert (
            session.scalar(
                select(func.count())
                .select_from(FinanceJournalBatch)
                .where(FinanceJournalBatch.source_id == group.assessment_id)
            )
            == 0
        )
        with (
            pytest.raises(DBAPIError, match="duplicate key"),
            session.begin_nested(),
        ):
            session.execute(
                text("""
                INSERT INTO uvse_finance_group_penalty_payment
                    (assessment_id, source_wallet_id, destination_wallet_id, amount_minor,
                     journal_batch_id, audit_record_id, posted_at)
                VALUES (:assessment, :source, :destination, 10000, :journal, :audit, now())
            """),
                {
                    "assessment": group.assessment_id,
                    "source": group.wallet_id,
                    "destination": uuid4(),
                    "journal": uuid4(),
                    "audit": uuid4(),
                },
            )
        with (
            pytest.raises(DBAPIError, match="history is immutable"),
            session.begin_nested(),
        ):
            session.execute(
                text(
                    "DELETE FROM uvse_finance_group_penalty_waiver WHERE assessment_id = :assessment"
                ),
                {"assessment": group.assessment_id},
            )
        voter_session = session.scalars(
            select(IdentitySession).where(IdentitySession.user_id == group.treasurer[1])
        ).one()
        voter_session.revoked_at = datetime.now(UTC)
    assert (
        setup.client.post(f"{path}/approve", json=treasurer, headers=final_key).status_code == 401
    )


@pytest.mark.postgres
def test_waiver_and_wallet_payment_race_has_one_terminal_resolution(
    setup: Setup, pg_engine: Engine, group_waiver: GroupFixture
) -> None:
    group = group_waiver
    path, terms = _propose(setup, group)
    for member, office in (
        (group.replacement_one, "chairperson"),
        (group.replacement_two, "secretary"),
    ):
        result = setup.client.post(
            f"{path}/approve",
            json={**terms, "office": office, "approve": True},
            headers=_key(member),
        )
        assert result.status_code == 200, result.text
    start = Barrier(2)

    def finalize() -> int:
        start.wait(timeout=10)
        return setup.client.post(
            f"{path}/approve",
            json={
                **terms,
                "office": "treasurer",
                "approve": True,
            },
            headers=_key(group.treasurer),
        ).status_code

    def pay() -> int:
        start.wait(timeout=10)
        return setup.client.post(
            group.payment_path, json={"wallet_pin": "123456"}, headers=_key(group.beneficiary)
        ).status_code

    with ThreadPoolExecutor(max_workers=2) as pool:
        finalizing, paying = pool.submit(finalize), pool.submit(pay)
        responses = (finalizing.result(timeout=30), paying.result(timeout=30))
    assert responses in {(200, 409), (409, 201)}
    with Session(pg_engine) as session:
        resolution = session.get(FinanceGroupPenaltyResolution, group.assessment_id)
        assert resolution is not None
        balance = session.get(FinanceWalletBalance, group.wallet_id)
        assert balance is not None
        waived = responses[0] == 200
        assert (session.get(FinanceGroupPenaltyWaiver, group.assessment_id) is not None) == waived
        assert (session.get(FinanceGroupPenaltyPayment, group.assessment_id) is not None) != waived
        assert resolution.kind == ("waived" if waived else "paid")
        assert balance.posted_minor == (25_000 if waived else 15_000)


@pytest.mark.postgres
def test_linked_proposer_and_ended_vote_cannot_satisfy_governance(
    setup: Setup, pg_engine: Engine, group_waiver: GroupFixture
) -> None:
    group = group_waiver
    path, terms = _propose(setup, group)
    with Session(pg_engine) as session, session.begin():
        person = VerifiedPerson(verification_method="manual_photo_id")
        session.add(person)
        session.flush()
        session.add_all(
            [
                IdentityPersonBinding(person_id=person.id, identity_id=member[1])
                for member in (group.proposer, group.replacement_one)
            ]
        )
        current_voter = VerifiedPerson(verification_method="manual_photo_id")
        session.add(current_voter)
        session.flush()
        voted_person_id = current_voter.id
        session.add(
            IdentityPersonBinding(person_id=voted_person_id, identity_id=group.replacement_two[1])
        )
    aliased = setup.client.post(
        f"{path}/approve",
        json={
            **terms,
            "office": "chairperson",
            "approve": True,
        },
        headers=_key(group.replacement_one),
    )
    assert aliased.status_code == 403, aliased.text
    first = setup.client.post(
        f"{path}/approve",
        json={
            **terms,
            "office": "chairperson",
            "approve": True,
        },
        headers=_key(group.replacement_two),
    )
    assert first.status_code == 200, first.text
    assert setup.client.get(path, headers=group.observer[0]).json()["available_offices"] == [
        "secretary"
    ]
    with Session(pg_engine) as session, session.begin():
        session.add(IdentityPersonBinding(person_id=voted_person_id, identity_id=group.observer[1]))
    alias_read = setup.client.get(path, headers=group.observer[0])
    assert alias_read.status_code == 404 and "reason" not in alias_read.json()
    assert setup.client.get(path, headers=group.treasurer[0]).status_code == 200

    with Session(pg_engine) as session, session.begin():
        prior_membership = session.get(Membership, group.replacement_two[2])
        assert prior_membership is not None
        prior_membership.state = "revoked"
        prior_membership.revoked_at = datetime.now(UTC)
    assert setup.client.get(path, headers=group.treasurer[0]).status_code == 404
    next_vote = setup.client.post(
        f"{path}/approve",
        json={
            **terms,
            "office": "treasurer",
            "approve": True,
        },
        headers=_key(group.treasurer),
    )
    assert next_vote.status_code == 409, next_vote.text
    assert next_vote.json()["error"]["code"] == "finance_group_waiver_prior_approval_stale"
    with Session(pg_engine) as session:
        assert session.scalar(select(func.count()).select_from(FinanceGroupGovernanceVote)) == 1
        assert session.get(FinanceGroupPenaltyResolution, group.assessment_id) is None


@pytest.mark.postgres
def test_existing_paid_penalty_backfills_resolution_on_upgrade(
    setup: Setup, pg_engine: Engine, group_waiver: GroupFixture
) -> None:
    group = group_waiver
    result = setup.client.post(
        group.payment_path,
        json={"wallet_pin": "123456"},
        headers=_key(group.beneficiary),
    )
    assert result.status_code == 201, result.text
    journal_id = UUID(result.json()["journal_batch_id"])
    config = migration_config()
    with pg_engine.begin() as connection:
        config.attributes["connection"] = connection
        command.downgrade(config, "0107_mgr_voluntary_exit")
        command.upgrade(config, "head")
        command.check(config)
    with Session(pg_engine) as session:
        payment = session.get(FinanceGroupPenaltyPayment, group.assessment_id)
        resolution = session.get(FinanceGroupPenaltyResolution, group.assessment_id)
        assert payment is not None and payment.journal_batch_id == journal_id
        assert resolution is not None and resolution.kind == "paid"
        assert session.get(FinanceGroupPenaltyWaiver, group.assessment_id) is None


@pytest.mark.postgres
def test_group_members_cannot_read_paid_case_reason(
    setup: Setup,
    group_waiver: GroupFixture,
) -> None:
    group = group_waiver
    path, _ = _propose(setup, group)
    assert setup.client.get(path, headers=group.observer[0]).status_code == 200
    payment = setup.client.post(
        group.payment_path,
        json={"wallet_pin": "123456"},
        headers=_key(group.beneficiary),
    )
    assert payment.status_code == 201, payment.text
    denied = setup.client.get(path, headers=group.observer[0])
    assert denied.status_code == 404 and "reason" not in denied.json()
    assert setup.client.get(path, headers=group.beneficiary[0]).json()["state"] == "paid"


@pytest.mark.postgres
def test_terminal_database_proof_rechecks_current_executive_and_voter_authority(
    setup: Setup,
    pg_engine: Engine,
    group_waiver: GroupFixture,
) -> None:
    group = group_waiver
    path, terms = _propose(setup, group)
    for member, office in (
        (group.replacement_one, "chairperson"),
        (group.replacement_two, "secretary"),
    ):
        response = setup.client.post(
            f"{path}/approve",
            json={
                **terms,
                "office": office,
                "approve": True,
            },
            headers=_key(member),
        )
        assert response.status_code == 200, response.text
    case_id = UUID(path.rsplit("/", 1)[-1])
    with Session(pg_engine) as session, session.begin():
        treasurer = session.scalars(
            select(ExecutiveAppointment).where(
                ExecutiveAppointment.member_user_id == group.treasurer[1],
            )
        ).one()
        audit = append_audit(
            session,
            actor_type="user",
            actor_id=group.treasurer[1],
            action="finance.contribution.mgr.penalty_waiver_approved",
            resource_type="finance_group_governance_case",
            resource_id=case_id,
            scope_id=group.group_id,
            outcome="success",
            request_id=uuid4(),
            details={"terms_sha256": f"sha256:{terms['terms_digest']}"},
        )
        session.add(
            FinanceGroupGovernanceVote(
                case_id=case_id,
                office="treasurer",
                office_appointment_id=treasurer.id,
                voter_id=group.treasurer[1],
                voter_membership_id=group.treasurer[2],
                voter_person_key=group.treasurer[1],
                audit_record_id=audit.id,
                approved_at=datetime.now(UTC),
            )
        )
        session.flush()
        same_cbo_group = Organization(
            kind="group",
            name="Synthetic receiving Group",
            parent_id=setup.cbo_id,
            parent_kind="cbo",
        )
        session.add(same_cbo_group)
        session.flush()
        transferred = session.get(Membership, group.replacement_one[2])
        voter = session.get(Identity, group.replacement_one[1])
        proposer = session.scalars(
            select(ExecutiveAppointment).where(
                ExecutiveAppointment.member_user_id == group.proposer[1],
            )
        ).one()
        seat_holder = session.get(Membership, group.beneficiary[2])
        assert transferred is not None and voter is not None and seat_holder is not None

        def insert_waiver() -> FinanceGroupPenaltyWaiver:
            record = append_audit(
                session,
                actor_type="user",
                actor_id=group.treasurer[1],
                action="finance.contribution.mgr.penalty_waived",
                resource_type="finance_group_governance_case",
                resource_id=case_id,
                scope_id=group.group_id,
                outcome="success",
                request_id=uuid4(),
                details={"terms_sha256": f"sha256:{terms['terms_digest']}"},
            )
            waiver = FinanceGroupPenaltyWaiver(
                assessment_id=group.assessment_id,
                case_id=case_id,
                audit_record_id=record.id,
                waived_at=datetime.now(UTC),
            )
            session.add(waiver)
            session.flush()
            return waiver

        baseline = session.begin_nested()
        assert insert_waiver().case_id == case_id
        baseline.rollback()
        for changes in (
            ((transferred, "group_id", same_cbo_group.id),),
            ((voter, "status", "suspended"),),
            ((proposer, "state", "revoked"), (proposer, "revoked_at", datetime.now(UTC))),
            ((seat_holder, "expires_at", datetime.now(UTC)),),
        ):
            with (
                pytest.raises(DBAPIError, match="requires three scoped approvals"),
                session.begin_nested(),
            ):
                for row, attribute, value in changes:
                    setattr(row, attribute, value)
                session.flush()
                insert_waiver()
        assert session.get(FinanceGroupPenaltyResolution, group.assessment_id) is None
