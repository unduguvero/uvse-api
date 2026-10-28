"""Frozen Django route audience contract and fail-closed unknown paths."""

import pytest

from uvse_api.domains.iam.authentication.legacy_routes import (
    legacy_audience_for_path,
    legacy_deletion_route,
    legacy_mfa_setup_route,
)
from uvse_api.domains.iam.contracts import Audience


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("/api/client/onboarding/security-pending/status", Audience.ONBOARDING),
        ("/api/client/onboarding/security/setup", Audience.CLIENT),
        ("/api/admin/onboarding/security/setup", Audience.ADMIN),
        ("/api/client/onboarding/status", Audience.ONBOARDING),
        ("/api/admin/onboarding/status", Audience.ONBOARDING),
        ("/api/client/auth/logout", Audience.CLIENT),
        ("/api/client/member/me", Audience.CLIENT),
        ("/api/admin/auth/refresh", Audience.ADMIN),
        ("/api/admin/workspaces/current", Audience.ADMIN),
        ("/api/admin/memberships/cbos/1/approve", Audience.ADMIN),
        ("/api/helpdesk/categories", Audience.WEB),
        ("/api/finance/loans/", Audience.WEB),
        ("/api/org/cbos", Audience.WEB),
        ("/api/token/refresh", Audience.WEB),
    ],
)
def test_exact_django_audience_map(path: str, expected: Audience) -> None:
    assert legacy_audience_for_path(path) == expected


@pytest.mark.parametrize(
    "path",
    ["/api/internal/unknown", "/api/client/unknown", "/api/admin/unknown",
     "/api/token/refresh/extra", "/api/", "/api/v1/users/me"],
)
def test_unknown_or_dynamic_paths_do_not_acquire_audience(path: str) -> None:
    assert legacy_audience_for_path(path) is None


def test_only_explicit_deletion_paths_receive_exception() -> None:
    assert legacy_deletion_route("/api/v1/users/me/deletion/")
    assert legacy_deletion_route("/api/v1/users/me/deletion/cancel")
    assert not legacy_deletion_route("/api/v1/users/other")


def test_only_dedicated_security_setup_routes_exempt_mfa() -> None:
    assert legacy_mfa_setup_route("/api/client/onboarding/security/setup")
    assert legacy_mfa_setup_route("/api/admin/onboarding/security/setup")
    assert not legacy_mfa_setup_route("/api/client/onboarding/status")
    assert not legacy_mfa_setup_route("/api/admin/workspaces/current")
    assert not legacy_mfa_setup_route("/api/v1/users/me/deletion")
