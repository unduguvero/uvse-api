"""Sandbox former-member recovery is a post-exit password reset, never a login grant."""

from datetime import timedelta
from unittest.mock import Mock
from uuid import UUID, uuid4

import pyotp
import pytest
from sqlalchemy import Engine, func, select
from sqlalchemy.orm import Session
from test_finance_former_member_receipts import (
    _EMAIL,
    _PASSWORD,
    _completion_fixture,
    _credentials,
    _reviewed_exit,
)
from test_finance_member_exit import ExitActors
from test_finance_member_exit import actors as actors
from test_signup_http import Setup, private_secret
from test_signup_http import setup as setup

from uvse_api.api.journeys import finance_former_member_receipts
from uvse_api.api.journeys import former_member_password_reset as recovery_api
from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.domains.iam.authentication.models import LoginChallenge
from uvse_api.domains.iam.contracts import Audience
from uvse_api.domains.iam.credentials.models import PasswordCredential
from uvse_api.domains.iam.credentials.passwords import verify_password
from uvse_api.domains.iam.credentials.reset_models import PasswordResetChallenge
from uvse_api.domains.iam.credentials.reset_service import (
    PasswordResetEmailQueue,
    PasswordResetService,
)
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.mfa.models import MfaFactor
from uvse_api.domains.iam.sessions.models import IdentitySession

_START = "/api/v1/auth/former-member/password-reset/start"
_CONFIRM = "/api/v1/auth/former-member/password-reset/confirm"
_GENERIC_CONFIRM = "/api/v1/auth/password-reset/confirm"
_FORMER_LOGIN = "/api/v1/auth/former-member/login"


def _complete_exit(
    engine: Engine, people: ExitActors, case_id: UUID, wallet_id: UUID | None = None
) -> None:
    with Session(engine) as session, session.begin():
        session.add(_completion_fixture(session, people, case_id, wallet_id))


def _verified_credentials(setup: Setup, engine: Engine, member_id: UUID) -> str:
    seed = _credentials(setup, engine, member_id)
    with Session(engine) as session, session.begin():
        identity = session.get_one(Identity, member_id)
        verified_at = session.scalar(select(func.clock_timestamp()))
        assert verified_at is not None
        identity.email_verified_at = verified_at
    return seed


@pytest.mark.postgres
def test_start_is_generic_and_requires_local_sandbox_and_completed_client_exit(
    setup: Setup,
    pg_engine: Engine,
    actors: ExitActors,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    case_id = _reviewed_exit(setup, pg_engine, actors)
    _verified_credentials(setup, pg_engine, actors.member_id)
    client_body = {"email": _EMAIL, "audience": "client"}

    monkeypatch.setattr(recovery_api, "is_local_sandbox", lambda _: True)
    before_exit = setup.client.post(_START, json=client_body)
    unknown = setup.client.post(
        _START, json={"email": "missing@example.test", "audience": "client"}
    )
    assert before_exit.status_code == unknown.status_code == 202
    assert set(before_exit.json()) == set(unknown.json()) == {"challenge_id", "expires_at"}
    with Session(pg_engine) as session:
        assert session.scalar(select(PasswordResetChallenge)) is None

    _complete_exit(pg_engine, actors, case_id)
    monkeypatch.setattr(recovery_api, "is_local_sandbox", lambda _: False)
    unavailable = setup.client.post(_START, json=client_body)
    assert unavailable.status_code == 404

    monkeypatch.setattr(recovery_api, "is_local_sandbox", lambda _: True)
    wrong_audience = setup.client.post(_START, json={"email": _EMAIL, "audience": "admin"})
    assert wrong_audience.status_code == 202
    assert set(wrong_audience.json()) == {"challenge_id", "expires_at"}
    ordinary = setup.client.post(
        "/api/v1/auth/password-reset/start", json={"email": _EMAIL, "audience": "client"}
    )
    assert ordinary.status_code == 202
    assert set(ordinary.json()) == {"challenge_id", "expires_at"}
    with Session(pg_engine) as session:
        assert session.scalar(select(PasswordResetChallenge)) is None

    issued = setup.client.post(_START, json=client_body)
    assert issued.status_code == 202, issued.text
    assert issued.headers["Cache-Control"] == "no-store"
    challenge_id = issued.json()["challenge_id"]
    code = private_secret(pg_engine, setup.crypto, challenge_id)
    with Session(pg_engine) as session:
        challenge = session.get_one(PasswordResetChallenge, challenge_id)
        marker = session.scalar(
            select(AuditRecord).where(
                AuditRecord.action == "credential.former_member_password_reset_requested",
                AuditRecord.resource_id == challenge.id,
            )
        )
        assert challenge.audience == "client"
        assert marker is not None
        assert marker.details == {
            "audience": "client",
            "purpose": "former_member",
            "exit_case_id": str(case_id),
        }
        assert session.scalar(select(LoginChallenge)) is None
    assert len(code) == 6


@pytest.mark.postgres
def test_reset_transaction_started_before_exit_does_not_issue_or_cancel_a_code(
    setup: Setup, pg_engine: Engine, actors: ExitActors
) -> None:
    case_id = _reviewed_exit(setup, pg_engine, actors)
    _verified_credentials(setup, pg_engine, actors.member_id)
    ordinary = setup.client.post(
        "/api/v1/auth/password-reset/start", json={"email": _EMAIL, "audience": "client"}
    )
    assert ordinary.status_code == 202
    ordinary_id = UUID(ordinary.json()["challenge_id"])
    email_queue = Mock(spec=PasswordResetEmailQueue)

    with Session(pg_engine) as session, session.begin():
        started_at = session.scalar(select(func.transaction_timestamp()))
        _complete_exit(pg_engine, actors, case_id)
        evidence = recovery_api._verified_exit(session, actors.member_id)
        assert started_at is not None and evidence is not None and started_at < evidence[1]

        started = PasswordResetService(session, setup.crypto, email_queue).start_former_member(
            email=_EMAIL,
            audience=Audience.CLIENT,
            request_id=uuid4(),
            exit_lookup=lambda member_id: recovery_api._verified_exit(session, member_id),
        )
        assert session.get(PasswordResetChallenge, started.challenge_id) is None
        assert session.get_one(PasswordResetChallenge, ordinary_id).invalidated_at is None
        assert (
            session.scalar(
                select(AuditRecord.id).where(AuditRecord.resource_id == started.challenge_id)
            )
            is None
        )
        assert not email_queue.mock_calls


@pytest.mark.postgres
def test_future_email_verification_cannot_start_or_confirm_former_member_reset(
    setup: Setup, pg_engine: Engine, actors: ExitActors, monkeypatch: pytest.MonkeyPatch
) -> None:
    case_id = _reviewed_exit(setup, pg_engine, actors)
    _verified_credentials(setup, pg_engine, actors.member_id)
    _complete_exit(pg_engine, actors, case_id)
    monkeypatch.setattr(recovery_api, "is_local_sandbox", lambda _: True)
    body = {"email": _EMAIL, "audience": "client"}
    issued = setup.client.post(_START, json=body)
    assert issued.status_code == 202
    challenge_id = issued.json()["challenge_id"]
    code = private_secret(pg_engine, setup.crypto, challenge_id)

    with Session(pg_engine) as session, session.begin():
        identity = session.get_one(Identity, actors.member_id)
        clock = session.scalar(select(func.clock_timestamp()))
        assert clock is not None
        identity.email_verified_at = clock + timedelta(hours=1)

    generic = setup.client.post(_START, json=body)
    assert generic.status_code == 202
    with Session(pg_engine) as session:
        assert session.get(PasswordResetChallenge, generic.json()["challenge_id"]) is None
        assert session.get_one(PasswordResetChallenge, challenge_id).invalidated_at is None

    denied = setup.client.post(
        _CONFIRM,
        json={
            "challenge_id": challenge_id,
            "code": code,
            "new_password": "replacement password for former member",
        },
    )
    assert denied.status_code == 403
    with Session(pg_engine) as session:
        assert verify_password(
            session.get_one(PasswordCredential, actors.member_id).password_hash, _PASSWORD
        )


@pytest.mark.postgres
def test_former_member_reset_rechecks_expiry_after_locking_credential(
    setup: Setup, pg_engine: Engine, actors: ExitActors, monkeypatch: pytest.MonkeyPatch
) -> None:
    case_id = _reviewed_exit(setup, pg_engine, actors)
    _verified_credentials(setup, pg_engine, actors.member_id)
    _complete_exit(pg_engine, actors, case_id)
    monkeypatch.setattr(recovery_api, "is_local_sandbox", lambda _: True)
    issued = setup.client.post(_START, json={"email": _EMAIL, "audience": "client"})
    assert issued.status_code == 202
    challenge_id = issued.json()["challenge_id"]
    code = private_secret(pg_engine, setup.crypto, challenge_id)
    with Session(pg_engine) as session:
        expires_at = session.get_one(PasswordResetChallenge, challenge_id).expires_at
    clocks = iter((expires_at - timedelta(seconds=1), expires_at))
    monkeypatch.setattr(PasswordResetService, "_clock", lambda _: next(clocks))

    denied = setup.client.post(
        _CONFIRM,
        json={
            "challenge_id": challenge_id,
            "code": code,
            "new_password": "replacement password for former member",
        },
    )
    assert denied.status_code == 403
    with Session(pg_engine) as session:
        credential = session.get_one(PasswordCredential, actors.member_id)
        challenge = session.get_one(PasswordResetChallenge, challenge_id)
        assert verify_password(credential.password_hash, _PASSWORD)
        assert challenge.consumed_at is None
        assert challenge.invalidated_at is not None


@pytest.mark.postgres
def test_pre_exit_reset_challenge_cannot_be_used_for_former_member_recovery(
    setup: Setup,
    pg_engine: Engine,
    actors: ExitActors,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    case_id = _reviewed_exit(setup, pg_engine, actors)
    _verified_credentials(setup, pg_engine, actors.member_id)
    normal = setup.client.post(
        "/api/v1/auth/password-reset/start", json={"email": _EMAIL, "audience": "client"}
    )
    assert normal.status_code == 202
    old_code = private_secret(pg_engine, setup.crypto, normal.json()["challenge_id"])
    _complete_exit(pg_engine, actors, case_id)
    monkeypatch.setattr(recovery_api, "is_local_sandbox", lambda _: True)

    denied = setup.client.post(
        _CONFIRM,
        json={
            "challenge_id": normal.json()["challenge_id"],
            "code": old_code,
            "new_password": "replacement password for former member",
        },
    )
    assert denied.status_code == 403
    with Session(pg_engine) as session:
        credential = session.get_one(PasswordCredential, actors.member_id)
        assert verify_password(credential.password_hash, _PASSWORD)
        challenge = session.get_one(PasswordResetChallenge, normal.json()["challenge_id"])
        assert challenge.invalidated_at is not None


@pytest.mark.postgres
def test_former_reset_requires_purpose_route_and_preserves_restricted_mfa_login(
    setup: Setup,
    pg_engine: Engine,
    actors: ExitActors,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    case_id = _reviewed_exit(setup, pg_engine, actors)
    seed = _verified_credentials(setup, pg_engine, actors.member_id)
    _complete_exit(pg_engine, actors, case_id)
    monkeypatch.setattr(recovery_api, "is_local_sandbox", lambda _: True)
    monkeypatch.setattr(finance_former_member_receipts, "is_local_sandbox", lambda _: True)

    with Session(pg_engine) as session:
        initial_version = session.get_one(Identity, actors.member_id).security_version

    started = setup.client.post(_START, json={"email": _EMAIL, "audience": "client"})
    assert started.status_code == 202, started.text
    challenge_id = started.json()["challenge_id"]
    code = private_secret(pg_engine, setup.crypto, challenge_id)
    new_password = "new synthetic former member password"
    wrong_code = "000000" if code != "000000" else "000001"
    denied = setup.client.post(
        _CONFIRM,
        json={"challenge_id": challenge_id, "code": wrong_code, "new_password": new_password},
    )
    assert denied.status_code == 403
    with Session(pg_engine) as session:
        challenge = session.get_one(PasswordResetChallenge, challenge_id)
        assert challenge.attempts == 1

    completed = setup.client.post(
        _CONFIRM,
        json={"challenge_id": challenge_id, "code": code, "new_password": new_password},
    )
    assert completed.status_code == 204, completed.text
    assert completed.headers["Cache-Control"] == "no-store"

    with Session(pg_engine) as session:
        identity = session.get_one(Identity, actors.member_id)
        factor = session.scalar(select(MfaFactor).where(MfaFactor.user_id == actors.member_id))
        credential = session.get_one(PasswordCredential, actors.member_id)
        challenge = session.get_one(PasswordResetChallenge, challenge_id)
        sessions = list(
            session.scalars(
                select(IdentitySession).where(IdentitySession.user_id == actors.member_id)
            )
        )
        assert identity.status == "closed"
        assert identity.security_version == initial_version + 1
        assert factor is not None and factor.state == "verified"
        assert factor.sealed_secret is not None
        assert setup.crypto.open(factor.sealed_secret, f"mfa-seed:{factor.id}") == seed
        assert verify_password(credential.password_hash, new_password)
        assert challenge.consumed_at is not None and challenge.attempts == 2
        assert sessions
        assert all(row.revoked_at is not None for row in sessions)
    assert (
        setup.client.post(
            "/api/v1/auth/login",
            json={"email": _EMAIL, "password": new_password, "audience": "client"},
        ).status_code
        == 403
    )

    former = setup.client.post(
        _FORMER_LOGIN,
        json={"email": _EMAIL, "password": new_password, "audience": "client"},
    )
    assert former.status_code == 200, former.text
    with Session(pg_engine) as session:
        now = session.scalar(select(func.clock_timestamp()))
        assert now is not None
    logged_in = setup.client.post(
        f"{_FORMER_LOGIN}/totp",
        json={
            "audience": "client",
            "challenge_token": former.json()["challenge_token"],
            "code": pyotp.TOTP(seed).at(now),
        },
    )
    assert logged_in.status_code == 200, logged_in.text
    assert logged_in.json()["purpose"] == "former_member"


@pytest.mark.postgres
def test_generic_confirmer_cannot_consume_former_member_challenge(
    setup: Setup,
    pg_engine: Engine,
    actors: ExitActors,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    case_id = _reviewed_exit(setup, pg_engine, actors)
    _verified_credentials(setup, pg_engine, actors.member_id)
    _complete_exit(pg_engine, actors, case_id)
    monkeypatch.setattr(recovery_api, "is_local_sandbox", lambda _: True)

    started = setup.client.post(_START, json={"email": _EMAIL, "audience": "client"})
    assert started.status_code == 202, started.text
    challenge_id = started.json()["challenge_id"]
    code = private_secret(pg_engine, setup.crypto, challenge_id)
    denied = setup.client.post(
        _GENERIC_CONFIRM,
        json={
            "challenge_id": challenge_id,
            "code": code,
            "new_password": "replacement password must stay unavailable",
        },
    )
    assert denied.status_code == 403
    with Session(pg_engine) as session:
        challenge = session.get_one(PasswordResetChallenge, challenge_id)
        credential = session.get_one(PasswordCredential, actors.member_id)
        assert challenge.invalidated_at is not None
        assert verify_password(credential.password_hash, _PASSWORD)
