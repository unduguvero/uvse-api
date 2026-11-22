"""Profile and evidence revisions stay behind real restricted-session proof."""

import re
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session

from uvse_api.domains.compliance.contracts import (
    AcceptedLegalReference,
    LegalDocumentType,
    get_legal_policy,
)
from uvse_api.domains.compliance.service import publish_document
from uvse_api.domains.iam.contracts import Audience, SessionPurpose
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.identities.service import create_identity
from uvse_api.domains.iam.identities.username import username_base
from uvse_api.domains.iam.sessions.service import issue_onboarding_session, resolve_token


def subject(session: Session):
    identity = create_identity(session, email="profile@example.com", request_id=uuid4())
    identity.email_verified_at = datetime.now(UTC)
    for kind in LegalDocumentType:
        publish_document(
            session,
            document_type=kind,
            version="test-1",
            title=f"TEST {kind}",
            content=f"TEST ONLY {kind}",
            operator_id=uuid4(),
            reason_code="test_fixture",
            request_id=uuid4(),
        )
    policy = get_legal_policy(session)
    policy.record_consents(
        identity.id,
        tuple(
            AcceptedLegalReference(doc.id, doc.document_type, doc.version, doc.content_hash, True)
            for doc in policy.current_documents()
        ),
        uuid4(),
    )
    issued = issue_onboarding_session(
        session, user_id=identity.id, audience=Audience.CLIENT, request_id=uuid4()
    )
    actor = resolve_token(
        session, issued.token.get_secret_value(), expected_audience=Audience.CLIENT
    )
    assert actor is not None
    return actor


def test_profile_round_trip_and_correction_are_persisted(pg_engine: Engine) -> None:
    from uvse_api.domains.iam.profiles.service import read_profile, save_profile

    with Session(pg_engine) as session, session.begin():
        actor = subject(session)
        first = save_profile(
            session,
            actor=actor,
            first_name="  Amina ",
            middle_name=None,
            last_name="O'Neil",
            phone="+254712345678",
            expected_revision=0,
            request_id=uuid4(),
        )
        assert first.first_name == "Amina" and first.middle_name is None and first.revision == 1
        identity = session.get(Identity, actor.user_id)
        assert identity is not None and identity.username == "aminaoneil"
        assigned_username = identity.username
    with Session(pg_engine) as session, session.begin():
        assert read_profile(session, user_id=actor.user_id) == first
        corrected = save_profile(
            session,
            actor=actor,
            first_name="Amina",
            middle_name="Wanjiku",
            last_name="O'Neil",
            phone="+254712345678",
            expected_revision=1,
            request_id=uuid4(),
        )
        assert corrected.revision == 2 and corrected.middle_name == "Wanjiku"
        identity = session.get(Identity, actor.user_id)
        assert identity is not None and identity.username == assigned_username
        with pytest.raises(ValueError, match="profile_revision_conflict"):
            save_profile(
                session,
                actor=actor,
                first_name="Stale",
                middle_name=None,
                last_name="Name",
                phone="+254712345678",
                expected_revision=1,
                request_id=uuid4(),
            )
        assert read_profile(session, user_id=actor.user_id) == corrected


def test_profile_username_collision_receives_alphanumeric_suffix(pg_engine: Engine) -> None:
    from uvse_api.domains.iam.profiles.service import save_profile

    with Session(pg_engine) as session, session.begin():
        actor = subject(session)
        session.add(
            Identity(
                email="reserved-username@example.com",
                username="aminaoneil",
                status="pending",
            )
        )
        session.flush()
        profile = save_profile(
            session,
            actor=actor,
            first_name="Amina",
            middle_name=None,
            last_name="O'Neil",
            phone="+254712345678",
            expected_revision=0,
            request_id=uuid4(),
        )
        identity = session.get(Identity, actor.user_id)
        assert identity is not None
        assert identity.username is not None
        assert re.fullmatch(r"aminaoneil[a-z0-9]{2,5}", identity.username)
        assert len(identity.username) <= 32
        assert profile.first_name == "Amina"


@pytest.mark.parametrize(
    ("first_name", "last_name", "expected"),
    [
        ("John", "Doe", "johndoe"),
        ("Mary Jane", "Smith", "maryjanesmith"),
        ("Anne-Marie", "O'Neil", "annemarieoneil"),
        ("José", "García", "josegarcia"),
        ("", "!!!", "member"),
    ],
)
def test_username_base_removes_separators_and_transliterates(
    first_name: str, last_name: str, expected: str
) -> None:
    assert username_base(first_name, last_name) == expected


@pytest.mark.parametrize(
    "change",
    ["audience", "purpose", "user", "expiry", "suspended", "unverified", "future_verified"],
)
def test_profile_denies_forged_actor_and_unavailable_subject(
    pg_engine: Engine, change: str
) -> None:
    from uvse_api.domains.iam.profiles.service import read_profile, save_profile

    with Session(pg_engine) as session, session.begin():
        actor = subject(session)
        actual_user = actor.user_id
        if change == "audience":
            actor = replace(actor, audience=Audience.ADMIN)
        elif change == "purpose":
            actor = replace(actor, purpose=SessionPurpose.BUSINESS)
        elif change == "user":
            actor = replace(actor, user_id=uuid4())
        elif change == "expiry":
            actor = replace(actor, expires_at=datetime.now(UTC) - timedelta(seconds=1))
        else:
            identity = session.get(Identity, actor.user_id)
            assert identity is not None
            if change == "suspended":
                identity.status = "suspended"
            elif change == "future_verified":
                identity.email_verified_at = datetime.now(UTC) + timedelta(hours=1)
            else:
                identity.email_verified_at = None
            session.flush()
        with pytest.raises(PermissionError):
            save_profile(
                session,
                actor=actor,
                first_name="Amina",
                middle_name=None,
                last_name="Member",
                phone="+254712345678",
                expected_revision=0,
                request_id=uuid4(),
            )
        assert read_profile(session, user_id=actual_user) is None


def test_profile_and_current_legal_changes_invalidate_state_version(pg_engine: Engine) -> None:
    from uvse_api.domains.iam.onboarding.service import read_onboarding_state
    from uvse_api.domains.iam.profiles.service import save_profile

    with Session(pg_engine) as session, session.begin():
        actor = subject(session)
        first = read_onboarding_state(session, actor=actor)
        assert not first.gates.profile_complete and first.state_version == 1
        assert read_onboarding_state(session, actor=actor).state_version == 1
        save_profile(
            session,
            actor=actor,
            first_name="Amina",
            middle_name=None,
            last_name="Member",
            phone="+254712345678",
            expected_revision=0,
            request_id=uuid4(),
        )
        second = read_onboarding_state(session, actor=actor)
        assert second.gates.profile_complete and second.state_version == 2
        assert not second.gates.totp_verified and not second.gates.wallet_pin_configured
    with Session(pg_engine) as session, session.begin():
        publish_document(
            session,
            document_type=LegalDocumentType.PRIVACY_POLICY,
            version="test-2",
            title="TEST Privacy",
            content="TEST ONLY changed",
            operator_id=uuid4(),
            reason_code="test_fixture",
            request_id=uuid4(),
        )
    with Session(pg_engine) as session, session.begin():
        third = read_onboarding_state(session, actor=actor)
        assert third.state_version == 3
        assert not third.gates.privacy_policy_current and third.gates.terms_of_service_current


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("first_name", "  "),
        ("last_name", "a\0b"),
        ("middle_name", "x" * 81),
        ("phone", "0712345678"),
        ("phone", "+１２３４５６７８９"),
        ("phone", "+0123456789"),
    ],
)
def test_invalid_profile_values_never_create_a_row(
    pg_engine: Engine, field: str, value: str
) -> None:
    from uvse_api.domains.iam.profiles.service import read_profile, save_profile

    values = {
        "first_name": "Amina",
        "middle_name": None,
        "last_name": "Member",
        "phone": "+254712345678",
    }
    values[field] = value
    with Session(pg_engine) as session, session.begin():
        actor = subject(session)
        with pytest.raises(ValueError, match="profile_invalid"):
            save_profile(
                session,
                actor=actor,
                first_name=str(values["first_name"]),
                middle_name=values["middle_name"],
                last_name=str(values["last_name"]),
                phone=str(values["phone"]),
                expected_revision=0,
                request_id=uuid4(),
            )
        assert read_profile(session, user_id=actor.user_id) is None


def test_profile_exact_retry_has_one_effect_and_late_failure_rolls_back(
    pg_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    from sqlalchemy import func

    from uvse_api.domains.audit.records.models import AuditRecord
    from uvse_api.domains.iam.profiles import service

    with Session(pg_engine) as session, session.begin():
        actor = subject(session)

        def fail_enqueue(*args: object, **kwargs: object) -> None:
            raise RuntimeError("test_late_failure")

        with monkeypatch.context() as patch:
            patch.setattr(service, "enqueue", fail_enqueue)
            with pytest.raises(RuntimeError, match="test_late_failure"):
                service.save_profile(
                    session,
                    actor=actor,
                    first_name="Amina",
                    middle_name=None,
                    last_name="Member",
                    phone="+254712345678",
                    expected_revision=0,
                    request_id=uuid4(),
                )
        assert service.read_profile(session, user_id=actor.user_id) is None
        first = service.save_profile(
            session,
            actor=actor,
            first_name="Amina",
            middle_name=None,
            last_name="Member",
            phone="+254712345678",
            expected_revision=0,
            request_id=uuid4(),
        )
        again = service.save_profile(
            session,
            actor=actor,
            first_name="Amina",
            middle_name=None,
            last_name="Member",
            phone="+254712345678",
            expected_revision=0,
            request_id=uuid4(),
        )
        assert first == again
        assert (
            session.execute(
                select(func.count())
                .select_from(AuditRecord)
                .where(AuditRecord.action == "profile.saved")
            ).scalar_one()
            == 1
        )
        audit = session.scalars(
            select(AuditRecord).where(AuditRecord.action == "profile.saved")
        ).one()
        assert audit.details == {"version": 1}


def test_profile_update_rechecks_expiry_after_blocking_profile_lock(pg_engine: Engine) -> None:
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event
    from time import monotonic, sleep

    from sqlalchemy import func, text

    from uvse_api.domains.iam.profiles.models import Profile
    from uvse_api.domains.iam.profiles.service import read_profile, save_profile
    from uvse_api.domains.iam.sessions.models import IdentitySession

    with Session(pg_engine) as session, session.begin():
        actor = subject(session)
        save_profile(
            session,
            actor=actor,
            first_name="Amina",
            middle_name=None,
            last_name="Member",
            phone="+254712345678",
            expected_revision=0,
            request_id=uuid4(),
        )
        record = session.get(IdentitySession, actor.session_id)
        assert record is not None
        # Leave enough time for the worker to reach the deliberately blocked
        # profile lock even when the full xdist suite is under PostgreSQL load.
        record.expires_at = datetime.now(UTC) + timedelta(seconds=15)
        actor = replace(actor, expires_at=record.expires_at)
    entered = Event()
    pids: list[int] = []

    def update() -> bool:
        with Session(pg_engine) as session, session.begin():
            session.execute(text("SET LOCAL statement_timeout = '25s'"))
            pids.append(session.execute(select(func.pg_backend_pid())).scalar_one())
            entered.set()
            try:
                save_profile(
                    session,
                    actor=actor,
                    first_name="Expired",
                    middle_name=None,
                    last_name="Member",
                    phone="+254712345678",
                    expected_revision=1,
                    request_id=uuid4(),
                )
            except PermissionError:
                return False
            return True

    with ThreadPoolExecutor(max_workers=1) as pool:
        with pg_engine.begin() as blocker:
            blocker.execute(
                select(Profile).where(Profile.user_id == actor.user_id).with_for_update()
            )
            future = pool.submit(update)
            assert entered.wait(timeout=10)
            deadline = monotonic() + 20
            with pg_engine.connect() as monitor:
                while True:
                    waiting = monitor.execute(
                        text("SELECT wait_event_type,query FROM pg_stat_activity WHERE pid=:pid"),
                        {"pid": pids[0]},
                    ).one()
                    if waiting[0] == "Lock" and "uvse_profile" in waiting[1]:
                        break
                    assert monotonic() < deadline
                    monitor.rollback()
                    sleep(0.01)
                while (
                    monitor.execute(select(func.clock_timestamp())).scalar_one() <= actor.expires_at
                ):
                    assert monotonic() < deadline
                    monitor.rollback()
                    sleep(0.01)
        assert future.result(timeout=8) is False
    with Session(pg_engine) as session:
        profile = read_profile(session, user_id=actor.user_id)
        assert profile is not None and profile.first_name == "Amina" and profile.revision == 1


@pytest.mark.parametrize("same_values", [True, False])
def test_parallel_profile_creates_have_one_revision_and_effect(
    pg_engine: Engine, same_values: bool
) -> None:
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    from sqlalchemy import func

    from uvse_api.domains.audit.records.models import AuditRecord
    from uvse_api.domains.iam.profiles.service import save_profile

    with Session(pg_engine) as session, session.begin():
        actor = subject(session)
    barrier = Barrier(2)

    def save(index: int) -> str:
        with Session(pg_engine) as session, session.begin():
            barrier.wait(timeout=5)
            try:
                save_profile(
                    session,
                    actor=actor,
                    first_name="Amina" if same_values or index == 0 else "Other",
                    middle_name=None,
                    last_name="Member",
                    phone="+254712345678",
                    expected_revision=0,
                    request_id=uuid4(),
                )
                return "saved"
            except ValueError as error:
                assert str(error) == "profile_revision_conflict"
                return "conflict"

    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(save, index) for index in range(2)]
        outcomes = sorted(future.result(timeout=8) for future in futures)
    assert outcomes == (["saved", "saved"] if same_values else ["conflict", "saved"])
    with Session(pg_engine) as session:
        assert (
            session.execute(
                select(func.count())
                .select_from(AuditRecord)
                .where(AuditRecord.action == "profile.saved")
            ).scalar_one()
            == 1
        )
