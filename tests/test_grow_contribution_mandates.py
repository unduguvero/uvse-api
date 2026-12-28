"""Grow program terms and wallet debit authority are separate durable records."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from hmac import digest
from secrets import token_urlsafe
from threading import Event
from time import monotonic, sleep
from uuid import UUID, uuid4

import pytest
from sqlalchemy import Engine, func, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session
from test_finance_fixed_deposits import _publish_kyc_requirement
from test_finance_lending_api import _add_recent_totp_proof
from test_grow_program_catalogue_http import _published_grow_program
from test_merry_go_round_wallet_collection import _wait_for_backend_lock
from test_signup_http import (
    Setup,
    _fund_synthetic_personal_wallet,
    _seed_contribution_client_member,
)
from test_signup_http import setup as setup

from uvse_api.api.journeys import application, finance_grow_contribution_mandates, finance_requests
from uvse_api.api.journeys.finance_grow_contribution_schedule_worker import (
    _initialize_schedules,
    schedule_grow_contribution_obligations,
)
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.domains.finance.programs.contracts import (
    GrowProgramContent,
    GrowProgramRecurringContribution,
)
from uvse_api.domains.finance.programs.contribution_mandate_models import (
    FinanceGrowContributionMandate,
)
from uvse_api.domains.finance.programs.contribution_schedule_models import (
    FinanceGrowContributionObligation,
    FinanceGrowContributionSchedule,
)
from uvse_api.domains.finance.programs.models import FinanceGrowProgram, FinanceGrowProgramVersion
from uvse_api.domains.finance.programs.savings_funding import provision_grow_savings_custody
from uvse_api.domains.finance.programs.service import (
    create_grow_program_revision,
    publish_grow_program_version,
)
from uvse_api.domains.finance.wallets.service import ensure_personal_wallet
from uvse_api.domains.iam.credentials.passwords import hash_password
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.wallet_pin.models import WalletPin
from uvse_api.domains.organizations.models import Membership


def _key(headers: dict[str, str]) -> dict[str, str]:
    return {**headers, "Idempotency-Key": token_urlsafe(24)}


@dataclass(frozen=True)
class _ScheduledGrant:
    program_id: UUID
    mandate_id: UUID
    identity_id: UUID
    headers: dict[str, str]
    signed: dict[str, str | bool]
    due: datetime

    @property
    def catalogue_path(self) -> str:
        return f"/api/v1/client/grow/program-catalogue/{self.program_id}"

    @property
    def wallet_id(self) -> UUID:
        return UUID(str(self.signed["wallet_id"]))


def _scheduled_grant(
    setup: Setup,
    engine: Engine,
    *,
    label: str,
    due: datetime,
    installments: int = 2,
    savings: dict[str, str | int] | None = None,
    seed_wallet_minor: int = 0,
) -> _ScheduledGrant:
    member, identity_id, _ = _seed_contribution_client_member(
        setup, engine, email=f"recurring-obligation-{label}@example.test"
    )
    with Session(engine) as session, session.begin():
        pin_digest = digest(
            b"p" * 64, b"uvse.wallet-pin.v1\0" + identity_id.bytes + b"\0" + b"123456", "sha256"
        ).hex()
        session.add(
            WalletPin(
                user_id=identity_id,
                password_hash=hash_password(pin_digest),
                pepper_version="v1",
                revision=1,
                failed_attempts=0,
            )
        )
        wallet_id = ensure_personal_wallet(session, identity_id=identity_id).id
        if seed_wallet_minor:
            assert (
                _fund_synthetic_personal_wallet(
                    session, identity_id=identity_id, amount_minor=seed_wallet_minor
                )
                == wallet_id
            )
    _, program_id = _published_grow_program(
        setup,
        engine,
        mode="open",
        capacity=None,
        recurring_contribution={
            "amount_minor": "1500",
            "frequency": "monthly",
            "first_due_at": due.isoformat(),
            "installments": installments,
            **(savings or {}),
        },
    )
    _add_recent_totp_proof(engine, member)
    base = f"/api/v1/client/grow/program-catalogue/{program_id}"
    enrolled = setup.client.post(f"{base}/enroll", headers=_key(member))
    assert enrolled.status_code == 201, enrolled.text
    terms: dict[str, str | bool] = {
        "version_id": enrolled.json()["version_id"],
        "terms_sha256": enrolled.json()["terms_sha256"],
    }
    accepted = setup.client.post(
        f"{base}/terms/accept", headers=_key(member), json={**terms, "accepted": True}
    )
    assert accepted.status_code == 201, accepted.text
    signed = {
        **terms,
        "authorize_recurring_debit": True,
        "wallet_id": str(wallet_id),
        "wallet_pin": "123456",
    }
    if savings is not None:
        missing = setup.client.post(
            f"{base}/contribution-mandates", headers=_key(member), json=signed
        )
        assert missing.status_code == 409
        assert missing.json()["error"]["code"] == "grow_program_savings_custody_unavailable"
        with Session(engine) as session, session.begin():
            provision_grow_savings_custody(
                session, program_id=UUID(program_id), environment="test", request_id=uuid4()
            )
    granted = setup.client.post(f"{base}/contribution-mandates", headers=_key(member), json=signed)
    assert granted.status_code == 201, granted.text
    authorized_at = datetime.fromisoformat(granted.json()["authorized_at"])
    assert authorized_at < due
    return _ScheduledGrant(
        UUID(program_id), UUID(granted.json()["mandate_id"]), identity_id, member, signed, due
    )


def _wait_until_due(engine: Engine, due: datetime) -> None:
    with engine.connect().execution_options(isolation_level="AUTOCOMMIT") as connection:
        now: datetime = connection.execute(select(func.clock_timestamp())).scalar_one()
        deadline = monotonic() + max(0, (due - now).total_seconds()) + 10
        while now < due:
            assert monotonic() < deadline
            sleep(min(0.5, (due - now).total_seconds()))
            now = connection.execute(select(func.clock_timestamp())).scalar_one()


@pytest.mark.postgres
def test_due_grow_occurrence_is_recorded_once_and_never_debits_the_wallet(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(finance_requests, "get_settings", application.get_settings)
    member, member_id, _ = _seed_contribution_client_member(
        setup, pg_engine, email="recurring-obligation-owner@example.test"
    )
    stranger, _, _ = _seed_contribution_client_member(
        setup, pg_engine, email="recurring-obligation-stranger@example.test"
    )
    with Session(pg_engine) as session, session.begin():
        pin_digest = digest(
            b"p" * 64, b"uvse.wallet-pin.v1\0" + member_id.bytes + b"\0" + b"123456", "sha256"
        ).hex()
        session.add(
            WalletPin(
                user_id=member_id,
                password_hash=hash_password(pin_digest),
                pepper_version="v1",
                revision=1,
                failed_attempts=0,
            )
        )
        wallet_id = ensure_personal_wallet(session, identity_id=member_id).id
        due = session.execute(select(func.clock_timestamp())).scalar_one() + timedelta(seconds=35)
    _, program_id = _published_grow_program(
        setup,
        pg_engine,
        mode="open",
        capacity=None,
        recurring_contribution={
            "amount_minor": "1500",
            "frequency": "monthly",
            "first_due_at": due.isoformat(),
            "installments": 2,
        },
    )
    _add_recent_totp_proof(pg_engine, member)
    base = f"/api/v1/client/grow/program-catalogue/{program_id}"
    enrolled = setup.client.post(f"{base}/enroll", headers=_key(member))
    assert enrolled.status_code == 201, enrolled.text
    signed = {
        "version_id": enrolled.json()["version_id"],
        "terms_sha256": enrolled.json()["terms_sha256"],
    }
    acceptance = setup.client.post(
        f"{base}/terms/accept", headers=_key(member), json={**signed, "accepted": True}
    )
    assert acceptance.status_code == 201, acceptance.text
    granted = setup.client.post(
        f"{base}/contribution-mandates",
        headers=_key(member),
        json={
            **signed,
            "authorize_recurring_debit": True,
            "wallet_id": str(wallet_id),
            "wallet_pin": "123456",
        },
    )
    assert granted.status_code == 201, granted.text
    assert datetime.fromisoformat(granted.json()["authorized_at"]) < due
    mandate = granted.json()["mandate_id"]
    path = f"{base}/contribution-mandates/{mandate}/obligations"
    assert schedule_grow_contribution_obligations(pg_engine, environment="test") == 0
    assert setup.client.get(path, headers=member).json()["items"] == []
    _wait_until_due(pg_engine, due)
    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(schedule_grow_contribution_obligations, pg_engine, environment="test")
        second = pool.submit(schedule_grow_contribution_obligations, pg_engine, environment="test")
        assert sorted((first.result(timeout=10), second.result(timeout=10))) == [0, 1]
    assert schedule_grow_contribution_obligations(pg_engine, environment="test") == 0
    page = setup.client.get(path, headers=member)
    assert page.status_code == 200, page.text
    (item,) = page.json()["items"]
    assert item["installment"] == 1 and item["amount_minor"] == "1500"
    assert datetime.fromisoformat(item["due_at"]) == due
    assert page.json()["next_after"] is None
    assert setup.client.get(path, headers=stranger).status_code == 404
    assert (
        setup.client.delete(f"{base}/contribution-mandates/{mandate}", headers=member).status_code
        == 200
    )
    assert setup.client.get(path, headers=member).json()["items"] == [item]
    with pg_engine.connect() as connection:
        assert connection.scalar(text("SELECT count(*) FROM uvse_finance_journal_batch")) == 0
        assert connection.scalar(text("SELECT count(*) FROM uvse_finance_hold")) == 0
        assert (
            connection.scalar(
                text("SELECT count(*) FROM uvse_finance_grow_contribution_obligation")
            )
            == 1
        )


@pytest.mark.postgres
def test_legacy_unsupported_schedules_are_retained_without_starving_due_work(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(finance_requests, "get_settings", application.get_settings)
    later = datetime.now(UTC) + timedelta(days=1)
    with monkeypatch.context() as legacy_catalogue:
        legacy_catalogue.setattr(
            GrowProgramRecurringContribution, "require_supported_schedule", lambda _terms: None
        )
        overlong = _scheduled_grant(
            setup, pg_engine, label="legacy-overlong", due=later, installments=1_000_000_000
        )
    catalogue = setup.client.get("/api/v1/client/grow/program-catalogue", headers=overlong.headers)
    assert catalogue.status_code == 200, catalogue.text
    (legacy,) = [
        item for item in catalogue.json()["items"] if item["program_id"] == str(overlong.program_id)
    ]
    assert legacy["recurring_contribution"]["installments"] == 1_000_000_000
    assert legacy["terms_sha256"] == overlong.signed["terms_sha256"]
    new_grant = setup.client.post(
        f"{overlong.catalogue_path}/contribution-mandates",
        headers=_key(overlong.headers),
        json=overlong.signed,
    )
    assert new_grant.status_code == 409
    assert new_grant.json()["error"]["code"] == "grow_program_contribution_terms_unavailable"

    malformed = _scheduled_grant(setup, pg_engine, label="legacy-malformed", due=later)
    with pg_engine.begin() as connection:
        # PG accepted the ISO-looking 24:00 used by the old storage check. Model it in a
        # synthetic historical version while leaving fixtures' ordinary financial evidence intact.
        trigger = (
            "ALTER TABLE uvse_finance_grow_program_version {} TRIGGER "
            "uvse_finance_grow_program_version_immutable"
        )
        connection.exec_driver_sql(trigger.format("DISABLE"))
        connection.execute(
            text("""
                UPDATE uvse_finance_grow_program_version
                SET recurring_contribution = jsonb_set(
                    recurring_contribution, '{first_due_at}', to_jsonb(CAST(:stored_due AS text))
                ) WHERE program_id = :program_id
            """),
            {
                "stored_due": f"{later.date().isoformat()}T24:00:00+00:00",
                "program_id": malformed.program_id,
            },
        )
        connection.exec_driver_sql(trigger.format("ENABLE"))

    ordinary = _scheduled_grant(
        setup, pg_engine, label="legacy-independent", due=datetime.now(UTC) + timedelta(seconds=30)
    )
    _wait_until_due(pg_engine, ordinary.due)
    assert schedule_grow_contribution_obligations(pg_engine, environment="test", limit=1) == 1
    assert schedule_grow_contribution_obligations(pg_engine, environment="test", limit=1) == 0
    with (
        pytest.raises(
            DBAPIError, match="Unsupported Grow schedule evidence is immutable"
        ) as blocked,
        pg_engine.begin() as connection,
    ):
        connection.exec_driver_sql("TRUNCATE uvse_finance_grow_contribution_schedule")
    assert getattr(blocked.value.orig, "sqlstate", None) == "23514"
    with Session(pg_engine) as session:
        (obligation,) = session.scalars(select(FinanceGrowContributionObligation)).all()
        assert obligation.mandate_id == ordinary.mandate_id
        for grant in (overlong, malformed):
            cursor = session.get(FinanceGrowContributionSchedule, grant.mandate_id)
            assert cursor is not None and cursor.unsupported_audit_id is not None
            assert cursor.next_installment is cursor.next_due_at is cursor.next_check_at is None
            audit = session.get(AuditRecord, cursor.unsupported_audit_id)
            assert audit is not None and audit.resource_id == grant.mandate_id
            assert audit.scope_id == grant.program_id and audit.outcome == "failure"
            assert audit.details == {"reason_code": "unsupported_recurring_terms"}


@pytest.mark.postgres
def test_due_worker_passes_locked_work_with_limit_one(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(finance_requests, "get_settings", application.get_settings)
    due = datetime.now(UTC) + timedelta(seconds=60)
    earlier = _scheduled_grant(setup, pg_engine, label="locked-earlier", due=due)
    following = [
        _scheduled_grant(
            setup, pg_engine, label=f"locked-later-{offset}", due=due + timedelta(seconds=offset)
        )
        for offset in (1, 2, 3)
    ]
    with Session(pg_engine) as session, session.begin():
        _initialize_schedules(session, limit=10)
    _wait_until_due(pg_engine, following[-1].due)
    expected: set[UUID] = set()
    for (model, row_id), later in zip(
        (
            (Identity, earlier.identity_id),
            (FinanceGrowProgram, earlier.program_id),
            (FinanceGrowContributionMandate, earlier.mandate_id),
        ),
        following,
        strict=True,
    ):
        with ThreadPoolExecutor(max_workers=1) as pool, Session(pg_engine) as holder:
            with holder.begin():
                assert holder.get(model, row_id, with_for_update=True) is not None
                run = pool.submit(
                    schedule_grow_contribution_obligations, pg_engine, environment="test", limit=1
                )
                assert run.result(timeout=10) == 1
        with Session(pg_engine) as session, session.begin():
            expected.add(later.mandate_id)
            assert (
                set(session.scalars(select(FinanceGrowContributionObligation.mandate_id)))
                == expected
            )
            cursor = session.get(FinanceGrowContributionSchedule, earlier.mandate_id)
            assert cursor is not None and cursor.next_installment == 1
            assert cursor.next_check_at is not None and cursor.next_check_at > earlier.due
            # Make the same untouched installment due for the next held-row check.
            cursor.next_check_at = cursor.next_due_at


def _direct_obligation(
    engine: Engine, grant: _ScheduledGrant, *, audit_count: int = 1, audit_amount: int = 1500
) -> None:
    with Session(engine) as session, session.begin():
        _insert_obligation(session, grant, audit_count=audit_count, audit_amount=audit_amount)


def _insert_obligation(
    session: Session, grant: _ScheduledGrant, *, audit_count: int = 1, audit_amount: int = 1500
) -> None:
    mandate = session.get(FinanceGrowContributionMandate, grant.mandate_id)
    assert mandate is not None
    obligation_id = uuid4()
    audit = append_audit(
        session,
        actor_type="system",
        action="finance.grow.contribution_installment_due",
        resource_type="finance_grow_contribution_obligation",
        resource_id=obligation_id,
        scope_id=grant.program_id,
        request_id=uuid4(),
        outcome="success",
        details={"count": audit_count, "amount_minor": audit_amount},
    )
    session.add(
        FinanceGrowContributionObligation(
            id=obligation_id,
            mandate_id=grant.mandate_id,
            enrollment_id=mandate.enrollment_id,
            installment=1,
            amount_minor=1500,
            due_at=grant.due,
            recorded_at=session.execute(select(func.clock_timestamp())).scalar_one(),
            audit_id=audit.id,
        )
    )
    session.flush()


@pytest.mark.postgres
def test_obligation_db_guard_rejects_wrong_audit_revocation_and_racing_publication(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(finance_requests, "get_settings", application.get_settings)
    due = datetime.now(UTC) + timedelta(seconds=45)
    revoked = _scheduled_grant(setup, pg_engine, label="guard-revoked", due=due)
    superseded = _scheduled_grant(setup, pg_engine, label="guard-superseded", due=due)
    with Session(pg_engine) as session, session.begin():
        _initialize_schedules(session, limit=10)
        version = session.scalars(
            select(FinanceGrowProgramVersion).where(
                FinanceGrowProgramVersion.program_id == superseded.program_id
            )
        ).one()
        admin_id = version.created_by
        create_grow_program_revision(
            session,
            program_id=superseded.program_id,
            expected_version=1,
            actor_id=admin_id,
            request_id=uuid4(),
            content=GrowProgramContent(
                title=version.title,
                objective=version.objective,
                sponsor=version.sponsor,
                eligibility=version.eligibility,
                capacity=version.capacity,
                enrollment_mode=version.enrollment_mode,
                enrollment_opens_at=version.enrollment_opens_at,
                enrollment_closes_at=version.enrollment_closes_at,
                schedule=version.schedule,
                budget_minor=version.budget_minor,
                benefits=version.benefits,
                terms="Superseding published terms require a separately authorized grant.",
            ),
        )
    _wait_until_due(pg_engine, due)
    error = "Grow installment requires exact due terms and authorization"
    with pytest.raises(DBAPIError, match=error):
        _direct_obligation(pg_engine, revoked, audit_count=2)
    with pytest.raises(DBAPIError, match=error):
        _direct_obligation(pg_engine, revoked, audit_amount=1499)
    path = f"{revoked.catalogue_path}/contribution-mandates/{revoked.mandate_id}"
    assert setup.client.delete(path, headers=revoked.headers).status_code == 200
    with pytest.raises(DBAPIError, match=error):
        _direct_obligation(pg_engine, revoked)
    with Session(pg_engine.execution_options(isolation_level="REPEATABLE READ")) as stale:
        with stale.begin():
            assert stale.get(FinanceGrowProgram, superseded.program_id) is not None
            with ThreadPoolExecutor(max_workers=1) as worker, Session(pg_engine) as publisher:
                with publisher.begin():
                    pid = publisher.execute(select(func.pg_backend_pid())).scalar_one()
                    publish_grow_program_version(
                        publisher,
                        program_id=superseded.program_id,
                        expected_version=2,
                        actor_id=admin_id,
                        request_id=uuid4(),
                    )
                    attempted = worker.submit(_direct_obligation, pg_engine, superseded)
                    _wait_for_backend_lock(pg_engine, pid)
                with pytest.raises(DBAPIError, match=error):
                    attempted.result(timeout=10)
            with pytest.raises(DBAPIError) as conflict, stale.begin_nested():
                _insert_obligation(stale, superseded)
            assert getattr(conflict.value.orig, "sqlstate", None) == "40001"
    with Session(pg_engine) as session:
        assert not session.scalars(select(FinanceGrowContributionObligation)).all()


@pytest.mark.postgres
def test_recurring_mandate_requires_accepted_terms_own_wallet_and_explicit_proof(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(finance_requests, "get_settings", application.get_settings)
    _, program_id = _published_grow_program(
        setup,
        pg_engine,
        mode="open",
        capacity=None,
        eligible_organization_ids=(setup.group_id,),
        recurring_contribution={
            "amount_minor": "120000",
            "frequency": "weekly",
            "first_due_at": (datetime.now(UTC) + timedelta(days=2)).isoformat(),
            "installments": 4,
        },
    )
    owner_headers, owner_id, membership_id = _seed_contribution_client_member(
        setup, pg_engine, email="recurring-mandate-owner@example.test", group_id=setup.group_id
    )
    other_headers, other_id, _ = _seed_contribution_client_member(
        setup, pg_engine, email="recurring-mandate-other@example.test"
    )
    with Session(pg_engine) as session, session.begin():
        pin_digest = digest(
            b"p" * 64, b"uvse.wallet-pin.v1\0" + owner_id.bytes + b"\0" + b"123456", "sha256"
        ).hex()
        session.add(
            WalletPin(
                user_id=owner_id,
                password_hash=hash_password(pin_digest),
                pepper_version="v1",
                revision=1,
                failed_attempts=0,
            )
        )
        wallet_id = ensure_personal_wallet(session, identity_id=owner_id).id
        other_wallet_id = ensure_personal_wallet(session, identity_id=other_id).id

    base = f"/api/v1/client/grow/program-catalogue/{program_id}"
    enrollment = setup.client.post(f"{base}/enroll", headers=_key(owner_headers))
    assert enrollment.status_code == 201, enrollment.text
    offered = enrollment.json()
    path = f"{base}/contribution-mandates"
    body = {
        "authorize_recurring_debit": True,
        "version_id": offered["version_id"],
        "terms_sha256": offered["terms_sha256"],
        "wallet_id": str(wallet_id),
        "wallet_pin": "123456",
    }
    denied = setup.client.post(path, headers=_key(owner_headers), json=body)
    assert denied.status_code == 403, denied.text
    assert denied.json()["error"]["code"] == "mfa_recent_proof_required"
    _add_recent_totp_proof(pg_engine, owner_headers)
    missing_terms = setup.client.post(path, headers=_key(owner_headers), json=body)
    assert missing_terms.status_code == 409, missing_terms.text
    assert missing_terms.json()["error"]["code"] == "grow_program_terms_acceptance_required"
    accepted = setup.client.post(
        f"{base}/terms/accept",
        headers=_key(owner_headers),
        json={
            "accepted": True,
            "version_id": offered["version_id"],
            "terms_sha256": offered["terms_sha256"],
        },
    )
    assert accepted.status_code == 201, accepted.text
    assert setup.client.get(path, headers=owner_headers).status_code == 404

    with Session(pg_engine) as session, session.begin():
        membership = session.get_one(Membership, membership_id)
        membership.group_id = None
        membership.group_parent_id = None
    wrong_cohort = setup.client.post(path, headers=_key(owner_headers), json=body)
    assert wrong_cohort.status_code == 403, wrong_cohort.text
    assert wrong_cohort.json()["error"]["code"] == "grow_program_contribution_scope_denied"
    with Session(pg_engine) as session, session.begin():
        membership = session.get_one(Membership, membership_id)
        membership.group_id = setup.group_id
        membership.group_parent_id = setup.cbo_id

    denied = setup.client.post(
        path, headers=_key(owner_headers), json={**body, "authorize_recurring_debit": False}
    )
    assert denied.status_code == 422, denied.text
    denied = setup.client.post(
        path, headers=_key(owner_headers), json={**body, "wallet_id": str(other_wallet_id)}
    )
    assert denied.status_code == 409, denied.text
    assert denied.json()["error"]["code"] == "finance_wallet_unavailable"
    proof = _key(owner_headers)
    granted = setup.client.post(path, headers=proof, json=body)
    assert granted.status_code == 201, granted.text
    assert granted.headers["cache-control"] == "no-store"
    mandate = granted.json()
    assert mandate["state"] == "authorized" and mandate["wallet_id"] == str(wallet_id)
    assert "wallet_pin" not in mandate
    assert setup.client.post(path, headers=proof, json=body).json() == mandate
    assert setup.client.post(path, headers=_key(owner_headers), json=body).status_code == 409
    assert setup.client.get(path, headers=owner_headers).json() == mandate

    exact = f"{path}/{mandate['mandate_id']}"
    assert setup.client.get(exact, headers=other_headers).status_code == 404
    assert setup.client.delete(exact, headers=other_headers).status_code == 404
    revoked = setup.client.delete(exact, headers=owner_headers)
    assert revoked.status_code == 200, revoked.text
    assert revoked.json()["state"] == "revoked"
    assert setup.client.delete(exact, headers=owner_headers).json() == revoked.json()
    retry = setup.client.post(path, headers=proof, json=body)
    assert retry.status_code == 201 and retry.json() == revoked.json()
    replacement = setup.client.post(path, headers=_key(owner_headers), json=body)
    assert replacement.status_code == 201, replacement.text
    assert replacement.json()["mandate_id"] != mandate["mandate_id"]
    replacement_path = f"{path}/{replacement.json()['mandate_id']}"
    assert setup.client.delete(replacement_path, headers=owner_headers).status_code == 200

    waiting = Event()
    proceed = Event()
    original_enqueue = finance_grow_contribution_mandates.enqueue

    def pause_at_effect(session, **values):
        if values["event_type"] == "finance.grow.program_contribution_mandate.authorized":
            waiting.set()
            assert proceed.wait(5)
        return original_enqueue(session, **values)

    monkeypatch.setattr(finance_grow_contribution_mandates, "enqueue", pause_at_effect)
    with ThreadPoolExecutor(max_workers=1) as pool:
        in_flight = pool.submit(setup.client.post, path, headers=_key(owner_headers), json=body)
        try:
            assert waiting.wait(5)
            with Session(pg_engine) as session, session.begin():
                now = session.execute(select(func.clock_timestamp())).scalar_one()
                _publish_kyc_requirement(session, setup, published_at=now, notice_effective_at=now)
        finally:
            proceed.set()
        changed_policy = in_flight.result(timeout=5)
    assert changed_policy.status_code == 403, changed_policy.text
    assert changed_policy.json()["error"]["code"] == "finance_member_restricted"
    historical = setup.client.get(replacement_path, headers=owner_headers)
    assert historical.status_code == 200 and historical.json()["state"] == "revoked"

    with pg_engine.connect() as connection:
        assert connection.scalar(text("SELECT count(*) FROM uvse_finance_journal_batch")) == 0
        assert connection.scalar(text("SELECT count(*) FROM uvse_finance_hold")) == 0
        assert (
            connection.scalar(
                text(
                    "SELECT count(*) FROM uvse_audit_record WHERE resource_type='finance_grow_contribution_mandate'"
                )
            )
            == 4
        )
    with (
        pytest.raises(DBAPIError, match="single revocation"),
        pg_engine.begin() as connection,
    ):
        connection.execute(
            text(
                "UPDATE uvse_finance_grow_contribution_mandate SET terms_sha256 = :hash WHERE id = :id"
            ),
            {"id": mandate["mandate_id"], "hash": "a" * 64},
        )
