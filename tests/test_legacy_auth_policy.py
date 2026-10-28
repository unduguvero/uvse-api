"""Django session equivalence: deny revoked, wrong-audience and ineligible access."""

from dataclasses import replace
from datetime import UTC, datetime, timedelta
from uuid import UUID

import pytest

from uvse_api.domains.iam.authentication.legacy_policy import (
    LegacyAccessClaims,
    LegacyAccessDenied,
    LegacyDjangoAuthenticator,
    LegacySessionEvidence,
    verify_legacy_access,
)
from uvse_api.domains.iam.contracts import Audience

USER = UUID("00000000-0000-0000-0000-000000000001")
SESSION = UUID("00000000-0000-0000-0000-000000000002")
NOW = datetime(2026, 10, 28, tzinfo=UTC)


def claims(audience: Audience = Audience.CLIENT) -> LegacyAccessClaims:
    return LegacyAccessClaims(USER, "bound-jti", audience, NOW + timedelta(minutes=10))


def evidence(audience: Audience = Audience.CLIENT) -> LegacySessionEvidence:
    return LegacySessionEvidence(
        session_id=SESSION,
        user_id=USER,
        jti="bound-jti",
        audience=audience,
        expires_at=NOW + timedelta(minutes=20),
        status="active",
        is_suspicious=False,
        user_is_active=True,
        profile_exists=True,
        mfa_setup_complete=True,
        account_deletion_requested=False,
    )


def validate(
    session: LegacySessionEvidence | None = None,
    token: LegacyAccessClaims | None = None,
    *,
    eligible: bool = True,
    deletion_exception: bool = False,
) -> None:
    verify_legacy_access(
        claims() if token is None else token,
        evidence() if session is None else session,
        expected_audience=Audience.CLIENT,
        eligible=eligible,
        deletion_exception=deletion_exception,
        now=NOW,
    )


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("jti", "rotated-away"),
        ("status", "expired"),
        ("status", "terminated"),
        ("status", "suspicious"),
        ("is_suspicious", True),
        ("user_is_active", False),
        ("profile_exists", False),
        ("mfa_setup_complete", False),
        ("account_deletion_requested", True),
        ("audience", Audience.ADMIN),
        ("expires_at", NOW - timedelta(seconds=1)),
    ],
)
def test_rejects_invalid_session(field: str, value: object) -> None:
    with pytest.raises(LegacyAccessDenied):
        validate(replace(evidence(), **{field: value}))


def test_approved_session_is_accepted() -> None:
    actor = verify_legacy_access(
        claims(),
        evidence(),
        expected_audience=Audience.CLIENT,
        eligible=True,
        now=NOW,
    )
    assert actor.user_id == USER
    assert actor.session_id == SESSION
    assert actor.audience is Audience.CLIENT


def test_eligibility_revocation_is_denied() -> None:
    with pytest.raises(LegacyAccessDenied):
        validate(eligible=False)


def test_access_token_expired_even_if_session_active() -> None:
    with pytest.raises(LegacyAccessDenied):
        validate(token=replace(claims(), expires_at=NOW - timedelta(seconds=1)))


def test_user_id_mismatch_is_denied() -> None:
    with pytest.raises(LegacyAccessDenied):
        validate(token=replace(claims(), user_id=SESSION))


def test_unbound_session_is_denied() -> None:
    with pytest.raises(LegacyAccessDenied):
        verify_legacy_access(
            claims(),
            None,
            expected_audience=Audience.CLIENT,
            eligible=True,
            now=NOW,
        )


def test_account_deletion_exception_is_strictly_scoped() -> None:
    deleting = replace(evidence(), account_deletion_requested=True)
    with pytest.raises(LegacyAccessDenied):
        validate(deleting)
    verify_legacy_access(
        claims(), deleting,
        expected_audience=Audience.CLIENT,
        eligible=False,
        deletion_exception=True,
        now=NOW,
    )
    with pytest.raises(LegacyAccessDenied):
        validate(replace(deleting, mfa_setup_complete=False), deletion_exception=True)


def test_missing_eligibility_provider_denies_valid_session() -> None:
    class FakeDecoder:
        def decode(self, raw: str) -> LegacyAccessClaims:
            assert raw == "valid"
            return claims()

    class FakeSessionReader:
        def lookup(self, user_id: UUID, jti: str) -> LegacySessionEvidence:
            assert user_id == USER
            assert jti == "bound-jti"
            return evidence()

    adapter = LegacyDjangoAuthenticator(FakeDecoder(), FakeSessionReader())
    with pytest.raises(LegacyAccessDenied, match="Eligibility denied"):
        adapter.authenticate_token("valid", expected_audience=Audience.CLIENT)


def test_time_naive_session_is_denied() -> None:
    with pytest.raises(LegacyAccessDenied):
        validate(replace(evidence(), expires_at=datetime(2027, 1, 1)))


def test_refreshed_jti_must_match_current_session() -> None:
    with pytest.raises(LegacyAccessDenied):
        validate(token=replace(claims(), jti="stale-jti"))


def test_only_mfa_setup_operation_may_exempt_incomplete_setup() -> None:
    incomplete = replace(evidence(), mfa_setup_complete=False)
    with pytest.raises(LegacyAccessDenied, match="MFA"):
        validate(incomplete)
    actor = verify_legacy_access(
        claims(),
        incomplete,
        expected_audience=Audience.CLIENT,
        eligible=True,
        now=NOW,
        require_mfa=False,
    )
    assert actor.user_id == USER
