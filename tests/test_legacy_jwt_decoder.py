"""Synthetic signed tokens exercise exact SimpleJWT access-claim requirements.

Fixtures use a throwaway test key; never use or log production secrets.
"""

from datetime import UTC, datetime, timedelta
from uuid import UUID

import jwt
import pytest

from uvse_api.domains.iam.authentication.jwt_decoder import DjangoAccessTokenDecoder
from uvse_api.domains.iam.authentication.legacy_policy import LegacyAccessDenied
from uvse_api.domains.iam.contracts import Audience

KEY = "synthetic-only-test-signing-key-do-not-deploy-123"
WRONG_KEY = "different-synthetic-signing-key-do-not-deploy"
USER = "00000000-0000-0000-0000-000000000001"


def issue_token(**changes: object) -> str:
    now = datetime.now(UTC)
    payload: dict[str, object] = {
        "token_type": "access",
        "exp": int((now + timedelta(minutes=10)).timestamp()),
        "iat": int(now.timestamp()),
        "jti": "unique-access-jti",
        "user_id": USER,
        "audience": "client",
    }
    payload.update(changes)
    return jwt.encode(payload, KEY, algorithm="HS256")


def decoder() -> DjangoAccessTokenDecoder:
    return DjangoAccessTokenDecoder(KEY)


def test_signed_access_token_decodes_required_django_claims() -> None:
    verified = decoder().decode(issue_token())
    assert verified.user_id == UUID(USER)
    assert verified.jti == "unique-access-jti"
    assert verified.audience == Audience.CLIENT
    assert verified.expires_at > datetime.now(UTC)


def test_signature_cannot_be_verified_with_wrong_key() -> None:
    with pytest.raises(LegacyAccessDenied):
        DjangoAccessTokenDecoder(WRONG_KEY).decode(issue_token())


@pytest.mark.parametrize(
    ("claim", "replacement"),
    [
        ("token_type", "refresh"),
        ("audience", "unexpected"),
        ("jti", ""),
        ("jti", "x" * 101),
        ("user_id", "not-a-uuid"),
        ("exp", 0),
    ],
)
def test_invalid_access_claims_are_denied(claim: str, replacement: object) -> None:
    with pytest.raises(LegacyAccessDenied):
        decoder().decode(issue_token(**{claim: replacement}))


@pytest.mark.parametrize(
    "claim",
    ["token_type", "audience", "jti", "user_id", "iat", "exp"],
)
def test_missing_claim_is_rejected(claim: str) -> None:
    now = datetime.now(UTC)
    payload: dict[str, object] = {
        "token_type": "access",
        "exp": int((now + timedelta(minutes=10)).timestamp()),
        "iat": int(now.timestamp()),
        "jti": "test-jti",
        "user_id": USER,
        "audience": "web",
    }
    del payload[claim]
    with pytest.raises(LegacyAccessDenied):
        decoder().decode(jwt.encode(payload, KEY, algorithm="HS256"))


def test_unsigned_token_is_not_accepted() -> None:
    payload = {
        "user_id": USER,
        "jti": "fake",
        "token_type": "access",
        "audience": "client",
        "exp": int((datetime.now(UTC) + timedelta(minutes=10)).timestamp()),
        "iat": int(datetime.now(UTC).timestamp()),
    }
    unsigned = jwt.encode(payload, key="", algorithm="none")
    with pytest.raises(LegacyAccessDenied):
        decoder().decode(unsigned)


def test_tampered_payload_is_rejected() -> None:
    token = issue_token()
    header, encoded_body, signature = token.split(".")
    tampered_body = encoded_body[:-1] + ("a" if encoded_body[-1] != "a" else "b")
    with pytest.raises(LegacyAccessDenied):
        decoder().decode(".".join((header, tampered_body, signature)))


def test_weak_key_is_rejected() -> None:
    with pytest.raises(ValueError, match="Strong verification key"):
        DjangoAccessTokenDecoder("short")
