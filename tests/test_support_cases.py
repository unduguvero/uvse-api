"""Private support case ownership, revision, pagination and notification behavior."""

import hashlib
import json
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from secrets import token_urlsafe
from uuid import UUID

import pytest
from cryptography.fernet import Fernet
from pydantic import ValidationError
from sqlalchemy import Engine, func, select
from sqlalchemy.orm import Session
from test_signup_http import Setup, kyc_reviewer
from test_signup_http import setup as setup

from uvse_api.api.journeys.support import SupportMessageCreate
from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.domains.iam.grants.models import PlatformGrant
from uvse_api.domains.iam.mfa.models import MfaFactor, MfaSessionProof
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.notifications.inbox.models import NotificationInboxItem
from uvse_api.domains.organizations.contracts import PLATFORM_PERMISSIONS
from uvse_api.domains.support.models import SupportCase, SupportCaseMessage
from uvse_api.infrastructure.idempotency.models import IdempotencyRecord
from uvse_api.infrastructure.outbox.models import OutboxEvent
from uvse_api.infrastructure.security.proofs import ProofProtector
from uvse_api.infrastructure.security.rate_limits import RateLimitBucket

CLIENT_CASES = "/api/v1/client/support/cases"
ADMIN_CASES = "/api/v1/admin/support/cases"
PRIVATE_SUBJECT = "Support subject: synthetic ref 123456"
PRIVATE_BODY = "Private synthetic support message 123456"


def _key() -> str:
    return token_urlsafe(24)


def _with_key(headers: dict[str, str]) -> dict[str, str]:
    return {**headers, "Idempotency-Key": _key()}


def _add_recent_totp_proof(engine: Engine, headers: dict[str, str]) -> None:
    token = headers["Authorization"].partition(" ")[2]
    with Session(engine) as session, session.begin():
        identity_session = session.scalar(
            select(IdentitySession).where(
                IdentitySession.token_digest == hashlib.sha256(token.encode()).hexdigest()
            )
        )
        assert identity_session is not None
        now = session.scalar(select(func.clock_timestamp()))
        assert now is not None
        factor = MfaFactor(
            user_id=identity_session.user_id,
            enrollment_session_id=identity_session.id,
            state="verified",
            sealed_secret="encrypted-test-secret",
            created_at=now - timedelta(days=1),
            expires_at=now + timedelta(days=1),
            verified_at=now,
            last_counter=1,
            revision=1,
        )
        session.add(factor)
        session.flush()
        session.add(
            MfaSessionProof(
                session_id=identity_session.id,
                user_id=identity_session.user_id,
                factor_id=factor.id,
                factor_revision=1,
                security_version=identity_session.security_version,
                audience=identity_session.audience,
                method="totp",
                verified_at=now,
            )
        )


@pytest.mark.postgres
def test_client_owned_case_support_queue_private_reply_and_history(
    setup: Setup, pg_engine: Engine
) -> None:
    owner, _ = kyc_reviewer(pg_engine, role="member", organization_id=setup.cbo_id, kind="cbo")
    other, _ = kyc_reviewer(pg_engine, role="member", organization_id=setup.cbo_id, kind="cbo")
    create_key = _key()
    created = setup.client.post(
        CLIENT_CASES,
        headers={**owner, "Idempotency-Key": create_key},
        json={"subject": PRIVATE_SUBJECT, "body": PRIVATE_BODY},
    )
    assert created.status_code == 201, created.text
    assert created.headers["cache-control"] == "no-store"
    detail = created.json()
    case_id = UUID(detail["case_id"])
    assert detail["state"] == "open" and detail["version"] == 1
    assert detail["subject"] == PRIVATE_SUBJECT
    assert detail["messages"][0]["body"] == PRIVATE_BODY
    assert detail["messages"][0]["sender"] == "member"

    replay = setup.client.post(
        CLIENT_CASES,
        headers={**owner, "Idempotency-Key": create_key},
        json={"subject": PRIVATE_SUBJECT, "body": PRIVATE_BODY},
    )
    assert replay.status_code == 201 and replay.json() == detail

    with Session(pg_engine) as session:
        case_row = session.get(SupportCase, case_id)
        message_row = session.scalar(
            select(SupportCaseMessage).where(SupportCaseMessage.case_id == case_id)
        )
        assert case_row is not None and message_row is not None
        assert PRIVATE_SUBJECT not in case_row.subject_ciphertext
        assert PRIVATE_BODY not in message_row.body_ciphertext

    denied = setup.client.get(f"{CLIENT_CASES}/{case_id}", headers=other)
    assert denied.status_code == 404
    assert denied.json()["error"]["code"] == "support_case_not_found"
    with Session(pg_engine) as session:
        other_session = session.scalar(
            select(IdentitySession).where(
                IdentitySession.token_digest
                == hashlib.sha256(other["Authorization"].partition(" ")[2].encode()).hexdigest()
            )
        )
        assert other_session is not None
        denied_budget = session.get(
            RateLimitBucket,
            setup.crypto.digest(
                str(other_session.user_id), context="rate-limit:support_case_client:subject"
            ),
        )
        assert denied_budget is not None and denied_budget.attempts == 1

    owner_list = setup.client.get(CLIENT_CASES, headers=owner)
    assert owner_list.status_code == 200
    assert owner_list.json()["items"][0]["subject"] == PRIVATE_SUBJECT

    missing_totp = setup.client.get(ADMIN_CASES, headers=setup.admin_headers)
    assert missing_totp.status_code == 403
    assert missing_totp.json()["error"]["code"] == "mfa_recent_proof_required"
    missing_detail_totp = setup.client.get(f"{ADMIN_CASES}/{case_id}", headers=setup.admin_headers)
    assert missing_detail_totp.status_code == 403
    assert missing_detail_totp.json()["error"]["code"] == "mfa_recent_proof_required"
    missing_reply_totp = setup.client.post(
        f"{ADMIN_CASES}/{case_id}/messages",
        headers=_with_key(setup.admin_headers),
        json={"body": "Synthetic reply", "expected_version": 1},
    )
    assert missing_reply_totp.status_code == 403
    assert missing_reply_totp.json()["error"]["code"] == "mfa_recent_proof_required"
    missing_status_totp = setup.client.post(
        f"{ADMIN_CASES}/{case_id}/status",
        headers=_with_key(setup.admin_headers),
        json={"state": "closed", "expected_version": 1},
    )
    assert missing_status_totp.status_code == 403
    assert missing_status_totp.json()["error"]["code"] == "mfa_recent_proof_required"
    with Session(pg_engine) as session:
        admin_session = session.scalar(
            select(IdentitySession).where(
                IdentitySession.token_digest
                == hashlib.sha256(
                    setup.admin_headers["Authorization"].partition(" ")[2].encode()
                ).hexdigest()
            )
        )
        assert admin_session is not None
        denied_admin_budget = session.get(
            RateLimitBucket,
            setup.crypto.digest(
                str(admin_session.user_id), context="rate-limit:support_case_admin:subject"
            ),
        )
        assert denied_admin_budget is not None and denied_admin_budget.attempts == 4

    admin = setup.admin_headers
    _add_recent_totp_proof(pg_engine, admin)
    queue = setup.client.get(ADMIN_CASES, headers=admin)
    assert queue.status_code == 200, queue.text
    item = queue.json()["items"][0]
    assert item == {
        "case_id": str(case_id),
        "state": "open",
        "version": 1,
        "created_at": detail["created_at"],
        "updated_at": detail["updated_at"],
    }
    assert PRIVATE_SUBJECT not in queue.text and PRIVATE_BODY not in queue.text
    assert "owner_id" not in item and "email" not in item

    admin_detail = setup.client.get(f"{ADMIN_CASES}/{case_id}", headers=admin)
    assert admin_detail.status_code == 200
    assert admin_detail.json()["subject"] == PRIVATE_SUBJECT
    assert admin_detail.json()["messages"][0]["body"] == PRIVATE_BODY

    second_case = setup.client.post(
        CLIENT_CASES,
        headers=_with_key(owner),
        json={"subject": "Second synthetic case", "body": "Another private message"},
    )
    assert second_case.status_code == 201
    client_page = setup.client.get(CLIENT_CASES, params={"limit": 1}, headers=owner)
    assert client_page.status_code == 200 and client_page.json()["next_cursor"] is not None
    client_older_page = setup.client.get(
        CLIENT_CASES,
        params={"limit": 1, "cursor": client_page.json()["next_cursor"]},
        headers=owner,
    )
    assert client_older_page.status_code == 200
    assert client_older_page.json()["items"][0]["case_id"] == str(case_id)
    invalid_cursor = setup.client.get(
        CLIENT_CASES,
        params={"cursor": client_page.json()["next_cursor"] + "x"},
        headers=owner,
    )
    assert invalid_cursor.status_code == 422

    admin_page = setup.client.get(ADMIN_CASES, params={"limit": 1}, headers=admin)
    assert admin_page.status_code == 200 and admin_page.json()["next_cursor"] is not None
    admin_older_page = setup.client.get(
        ADMIN_CASES,
        params={"limit": 1, "cursor": admin_page.json()["next_cursor"]},
        headers=admin,
    )
    assert admin_older_page.status_code == 200
    assert admin_older_page.json()["items"][0]["case_id"] == str(case_id)

    reply_body = {"body": "Synthetic support reply", "expected_version": 1}
    reply_key = _key()
    reply_headers = {**admin, "Idempotency-Key": reply_key}
    reply = setup.client.post(
        f"{ADMIN_CASES}/{case_id}/messages", headers=reply_headers, json=reply_body
    )
    assert reply.status_code == 200, reply.text
    assert reply.json()["version"] == 2
    assert reply.json()["messages"][-1]["sender"] == "support"
    reply_replay = setup.client.post(
        f"{ADMIN_CASES}/{case_id}/messages", headers=reply_headers, json=reply_body
    )
    assert reply_replay.status_code == 200
    assert reply_replay.json() == reply.json()

    admin_session_id: UUID | None = None
    with Session(pg_engine) as session, session.begin():
        admin_token = admin["Authorization"].partition(" ")[2]
        admin_session = session.scalar(
            select(IdentitySession).where(
                IdentitySession.token_digest == hashlib.sha256(admin_token.encode()).hexdigest()
            )
        )
        assert admin_session is not None
        admin_session_id = admin_session.id
        proof = session.get(MfaSessionProof, admin_session.id)
        assert proof is not None
        now = session.scalar(select(func.clock_timestamp()))
        assert now is not None
        proof.verified_at = now - timedelta(minutes=10)
    stale_replay = setup.client.post(
        f"{ADMIN_CASES}/{case_id}/messages", headers=reply_headers, json=reply_body
    )
    assert stale_replay.status_code == 403
    assert stale_replay.json()["error"]["code"] == "mfa_recent_proof_required"
    assert admin_session_id is not None
    with Session(pg_engine) as session, session.begin():
        proof = session.get(MfaSessionProof, admin_session_id)
        assert proof is not None
        now = session.scalar(select(func.clock_timestamp()))
        assert now is not None
        proof.verified_at = now

    status = setup.client.post(
        f"{ADMIN_CASES}/{case_id}/status",
        headers=_with_key(admin),
        json={"state": "closed", "expected_version": 2},
    )
    assert status.status_code == 200, status.text
    assert status.json()["state"] == "closed" and status.json()["version"] == 3
    closed_reply = setup.client.post(
        f"{CLIENT_CASES}/{case_id}/messages",
        headers=_with_key(owner),
        json={"body": "Should not post", "expected_version": 3},
    )
    assert closed_reply.status_code == 409
    assert closed_reply.json()["error"]["code"] == "support_case_closed"

    reopened = setup.client.post(
        f"{ADMIN_CASES}/{case_id}/status",
        headers=_with_key(admin),
        json={"state": "open", "expected_version": 3},
    )
    assert reopened.status_code == 200 and reopened.json()["version"] == 4
    owner_reply = setup.client.post(
        f"{CLIENT_CASES}/{case_id}/messages",
        headers=_with_key(owner),
        json={"body": "Synthetic follow-up", "expected_version": 4},
    )
    assert owner_reply.status_code == 200 and owner_reply.json()["version"] == 5

    latest_page = setup.client.get(
        f"{CLIENT_CASES}/{case_id}", params={"messages_limit": 2}, headers=owner
    )
    assert latest_page.status_code == 200
    assert [message["body"] for message in latest_page.json()["messages"]] == [
        "Synthetic support reply",
        "Synthetic follow-up",
    ]
    older = setup.client.get(
        f"{CLIENT_CASES}/{case_id}",
        params={"messages_limit": 2, "messages_cursor": latest_page.json()["messages_next_cursor"]},
        headers=owner,
    )
    assert older.status_code == 200
    assert [message["body"] for message in older.json()["messages"]] == [PRIVATE_BODY]
    assert older.json()["messages_next_cursor"] is None

    with Session(pg_engine) as session:
        notices = list(
            session.scalars(
                select(NotificationInboxItem).where(
                    NotificationInboxItem.recipient_id
                    == session.scalar(
                        select(SupportCase.owner_id).where(SupportCase.id == case_id)
                    ),
                    NotificationInboxItem.notice_kind == "support.case.updated",
                )
            )
        )
        assert len(notices) == 3
        assert all(PRIVATE_BODY not in item.message for item in notices)
        idem_rows = list(session.scalars(select(IdempotencyRecord)))
        assert idem_rows
        assert all(
            PRIVATE_BODY not in json.dumps(row.response)
            and PRIVATE_SUBJECT not in json.dumps(row.response)
            for row in idem_rows
        )
        support_audits = list(
            session.scalars(select(AuditRecord).where(AuditRecord.resource_type == "support_case"))
        )
        assert support_audits
        assert all(
            PRIVATE_BODY not in json.dumps(record.details)
            and PRIVATE_SUBJECT not in json.dumps(record.details)
            for record in support_audits
        )
        support_outbox = session.scalar(
            select(OutboxEvent.id).where(OutboxEvent.resource_type == "support_case")
        )
        assert support_outbox is None

    with Session(pg_engine) as session, session.begin():
        token = admin["Authorization"].partition(" ")[2]
        admin_session = session.scalar(
            select(IdentitySession).where(
                IdentitySession.token_digest == hashlib.sha256(token.encode()).hexdigest()
            )
        )
        assert admin_session is not None and admin_session.platform_grant_id is not None
        grant = session.get(PlatformGrant, admin_session.platform_grant_id)
        assert grant is not None
        now = session.scalar(select(func.clock_timestamp()))
        assert now is not None
        grant.status = "revoked"
        grant.revoked_at = now
    revoked_grant_replay = setup.client.post(
        f"{ADMIN_CASES}/{case_id}/messages", headers=reply_headers, json=reply_body
    )
    assert revoked_grant_replay.status_code == 403
    assert revoked_grant_replay.json()["error"]["code"] == "access_denied"
    assert PRIVATE_BODY not in revoked_grant_replay.text


@pytest.mark.postgres
def test_support_case_revision_serializes_reply_and_close_and_denies_scoped_admin(
    setup: Setup, pg_engine: Engine
) -> None:
    owner, _ = kyc_reviewer(pg_engine, role="member", organization_id=setup.cbo_id, kind="cbo")
    create = setup.client.post(
        CLIENT_CASES,
        headers=_with_key(owner),
        json={"subject": "Synthetic concurrent case", "body": "Initial message"},
    )
    assert create.status_code == 201, create.text
    case_id = create.json()["case_id"]
    admin = setup.admin_headers
    _add_recent_totp_proof(pg_engine, admin)

    with ThreadPoolExecutor(max_workers=2) as executor:
        reply = executor.submit(
            setup.client.post,
            f"{CLIENT_CASES}/{case_id}/messages",
            headers=_with_key(owner),
            json={"body": "Concurrent reply", "expected_version": 1},
        )
        close = executor.submit(
            setup.client.post,
            f"{ADMIN_CASES}/{case_id}/status",
            headers=_with_key(admin),
            json={"state": "closed", "expected_version": 1},
        )
        responses = (reply.result(timeout=15), close.result(timeout=15))
    assert sum(response.status_code == 200 for response in responses) == 1
    assert sum(response.status_code == 409 for response in responses) == 1
    conflict = next(response for response in responses if response.status_code == 409)
    assert conflict.json()["error"]["code"] == "support_case_version_conflict"

    scoped, _ = kyc_reviewer(
        pg_engine,
        role="foundation_admin",
        organization_id=setup.foundation_id,
        kind="foundation",
    )
    _add_recent_totp_proof(pg_engine, scoped)
    denied = setup.client.get(ADMIN_CASES, headers=scoped)
    assert denied.status_code == 403
    assert denied.json()["error"]["code"] == "support_access_denied"


def test_support_capabilities_are_platform_grant_only() -> None:
    assert {"support.case.read", "support.case.reply", "support.case.status"} <= set(
        PLATFORM_PERMISSIONS
    )


def test_support_text_encoded_bound_fits_private_ciphertext() -> None:
    protector = ProofProtector(Fernet.generate_key().decode("ascii"), "i" * 64)
    request_body = {"body": "😀" * 900, "expected_version": 1}
    validated = SupportMessageCreate.model_validate(request_body)
    context = "support.case:" + "0" * 36 + ":message:" + "1" * 36 + ":body"
    sealed = protector.seal(validated.body, context)
    assert len(sealed) <= 16_384
    assert protector.open(sealed, context) == validated.body
    with pytest.raises(ValidationError):
        SupportMessageCreate.model_validate({"body": "😀" * 1100, "expected_version": 1})
