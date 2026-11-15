"""Server verification evidence, bounded guesses and restart-safe private messages."""

import base64
import json
import os
from datetime import timedelta
from uuid import uuid4

import pytest
from sqlalchemy import Engine, func, select
from sqlalchemy.orm import Session

from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.domains.iam.contracts import Audience
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.identities.service import create_identity
from uvse_api.domains.iam.verification.models import EmailVerificationChallenge
from uvse_api.domains.iam.verification.service import EmailVerificationService
from uvse_api.domains.notifications.delivery.models import EmailDelivery
from uvse_api.domains.notifications.delivery.service import SqlEmailQueue
from uvse_api.infrastructure.security.proofs import ProofProtector


def protector() -> ProofProtector:
    return ProofProtector(base64.urlsafe_b64encode(os.urandom(32)).decode(), "z" * 64)


def current_code(session: Session, crypto: ProofProtector, challenge_id: object) -> str:
    delivery = session.scalars(
        select(EmailDelivery).where(EmailDelivery.resource_id == challenge_id)
    ).one()
    assert delivery.sealed_payload is not None
    return str(json.loads(crypto.open(delivery.sealed_payload, f"email:{delivery.id}"))["secret"])


@pytest.mark.postgres
def test_verification_survives_restart_bounds_guesses_and_rejects_replay(pg_engine: Engine) -> None:
    crypto = protector()
    with Session(pg_engine) as session, session.begin():
        identity = create_identity(session, email="member@example.com", request_id=uuid4())
        user_id = identity.id
        service = EmailVerificationService(session, crypto, SqlEmailQueue(session, crypto))
        challenge = service.issue(user_id=user_id, audience=Audience.CLIENT, request_id=uuid4())
        code = current_code(session, crypto, challenge.challenge_id)
        assert len(code) == 6 and code.isdigit()
        with pytest.raises(ValueError, match="verification_cooldown"):
            service.issue(user_id=user_id, audience=Audience.CLIENT, request_id=uuid4())
    with Session(pg_engine) as session, session.begin():
        service = EmailVerificationService(session, crypto, SqlEmailQueue(session, crypto))
        assert service.status(user_id=user_id, audience=Audience.ADMIN) is None
        assert not service.confirm(
            user_id=user_id,
            audience=Audience.ADMIN,
            challenge_id=challenge.challenge_id,
            code=code,
            request_id=uuid4(),
        )
        wrong = "000000" if code != "000000" else "999999"
        for _ in range(5):
            assert not service.confirm(
                user_id=user_id,
                audience=Audience.CLIENT,
                challenge_id=challenge.challenge_id,
                code=wrong,
                request_id=uuid4(),
            )
        assert not service.confirm(
            user_id=user_id,
            audience=Audience.CLIENT,
            challenge_id=challenge.challenge_id,
            code=code,
            request_id=uuid4(),
        )
        persisted_identity = session.get(Identity, user_id)
        assert persisted_identity is not None
        assert persisted_identity.email_verified_at is None
        row = session.get(EmailVerificationChallenge, challenge.challenge_id)
        assert row is not None
        row.created_at -= timedelta(seconds=61)
        replacement = service.issue(user_id=user_id, audience=Audience.CLIENT, request_id=uuid4())
        replacement_code = current_code(session, crypto, replacement.challenge_id)
        assert replacement.challenge_id != challenge.challenge_id
        assert not service.confirm(
            user_id=user_id,
            audience=Audience.CLIENT,
            challenge_id=challenge.challenge_id,
            code=code,
            request_id=uuid4(),
        )
    with Session(pg_engine) as session, session.begin():
        service = EmailVerificationService(session, crypto, SqlEmailQueue(session, crypto))
        assert service.confirm(
            user_id=user_id,
            audience=Audience.CLIENT,
            challenge_id=replacement.challenge_id,
            code=replacement_code,
            request_id=uuid4(),
        )
        assert not service.confirm(
            user_id=user_id,
            audience=Audience.CLIENT,
            challenge_id=replacement.challenge_id,
            code=replacement_code,
            request_id=uuid4(),
        )
        identity = session.get(Identity, user_id)
        assert identity is not None
        assert identity.email_verified_at is not None
        assert identity.status == "pending" and identity.activated_at is None
        assert (
            session.scalar(
                select(func.count())
                .select_from(EmailDelivery)
                .where(EmailDelivery.sealed_payload.is_not(None))
            )
            == 0
        )


@pytest.mark.postgres
@pytest.mark.parametrize("change", ["expiry", "contact", "suspend"])
def test_expired_contact_changed_or_suspended_subject_cannot_verify(
    pg_engine: Engine, change: str
) -> None:
    crypto = protector()
    with Session(pg_engine) as session, session.begin():
        identity = create_identity(session, email="member@example.com", request_id=uuid4())
        service = EmailVerificationService(session, crypto, SqlEmailQueue(session, crypto))
        challenge = service.issue(user_id=identity.id, audience=Audience.CLIENT, request_id=uuid4())
        code = current_code(session, crypto, challenge.challenge_id)
        row = session.get(EmailVerificationChallenge, challenge.challenge_id)
        assert row is not None
        if change == "expiry":
            row.created_at -= timedelta(minutes=20)
            row.expires_at -= timedelta(minutes=20)
        elif change == "contact":
            identity.email = "new@example.com"
        else:
            identity.status = "suspended"
        session.flush()
        assert not service.confirm(
            user_id=identity.id,
            audience=Audience.CLIENT,
            challenge_id=challenge.challenge_id,
            code=code,
            request_id=uuid4(),
        )
        assert identity.email_verified_at is None
        if change in {"expiry", "contact"}:
            denial = session.scalar(
                select(AuditRecord).where(
                    AuditRecord.action == "email_verification.denied",
                    AuditRecord.resource_id == challenge.challenge_id,
                )
            )
            assert denial is not None
            assert denial.outcome == "denied"


@pytest.mark.postgres
def test_two_workers_can_consume_email_code_only_once(pg_engine: Engine) -> None:
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    crypto = protector()
    with Session(pg_engine) as session, session.begin():
        identity = create_identity(session, email="member@example.com", request_id=uuid4())
        user_id = identity.id
        service = EmailVerificationService(session, crypto, SqlEmailQueue(session, crypto))
        challenge = service.issue(user_id=user_id, audience=Audience.CLIENT, request_id=uuid4())
        code = current_code(session, crypto, challenge.challenge_id)
    barrier = Barrier(2)

    def consume() -> bool:
        with Session(pg_engine) as session, session.begin():
            service = EmailVerificationService(session, crypto, SqlEmailQueue(session, crypto))
            barrier.wait(timeout=5)
            return service.confirm(
                user_id=user_id,
                audience=Audience.CLIENT,
                challenge_id=challenge.challenge_id,
                code=code,
                request_id=uuid4(),
            )

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: consume(), range(2)))
    assert sorted(results) == [False, True]
