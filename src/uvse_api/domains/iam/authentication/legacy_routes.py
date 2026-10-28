"""Exact Django audience routing snapshot, not a new public URL registry.

Reference: undugufcms/users/audiences.py at 2026-10-28 revision.
"""

from uvse_api.domains.iam.contracts import Audience

_EXACT = {"/api/token/refresh": Audience.WEB}
_PREFIXES: tuple[tuple[str, Audience], ...] = (
    ("/api/client/onboarding/security-pending/", Audience.ONBOARDING),
    ("/api/client/onboarding/security/", Audience.CLIENT),
    ("/api/admin/onboarding/security/", Audience.ADMIN),
    ("/api/client/onboarding/", Audience.ONBOARDING),
    ("/api/admin/onboarding/", Audience.ONBOARDING),
    ("/api/client/auth/", Audience.CLIENT),
    ("/api/client/member/", Audience.CLIENT),
    ("/api/admin/auth/", Audience.ADMIN),
    ("/api/admin/workspaces/", Audience.ADMIN),
    ("/api/admin/memberships/", Audience.ADMIN),
    ("/api/operations/", Audience.WEB),
    ("/api/security/", Audience.WEB),
    ("/api/users/auth/", Audience.WEB),
    ("/api/users/profiles/", Audience.WEB),
    ("/api/users/documents/", Audience.WEB),
    ("/api/users/contacts/", Audience.WEB),
    ("/api/org/", Audience.WEB),
    ("/api/wallets/", Audience.WEB),
    ("/api/finance/", Audience.WEB),
    ("/api/communications/", Audience.WEB),
    ("/api/helpdesk/", Audience.WEB),
    ("/api/analytics/", Audience.WEB),
)
_DELETION_ROUTES = frozenset(
    {
        "/api/v1/users/me",
        "/api/v1/users/me/deletion",
        "/api/v1/users/me/deletion/cancel",
    }
)


def legacy_audience_for_path(path: str) -> Audience | None:
    """Match Django prefix priority, not client-provided audience hints."""
    exact = _EXACT.get(path)
    if exact is not None:
        return exact
    for prefix, audience in _PREFIXES:
        if path == prefix.rstrip("/") or path.startswith(prefix):
            return audience
    return None


def legacy_deletion_route(path: str) -> bool:
    return path.rstrip("/") in _DELETION_ROUTES


_MFA_SETUP_ROUTES = (
    "/api/client/onboarding/security/",
    "/api/admin/onboarding/security/",
)


def legacy_mfa_setup_route(path: str) -> bool:
    """Django SecurityOnboardingJWTAuth exempts incomplete setup, not eligibility."""
    return any(
        path == prefix.rstrip("/") or path.startswith(prefix)
        for prefix in _MFA_SETUP_ROUTES
    )
