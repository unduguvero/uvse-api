"""Fail-closed internal guard, not a replacement for Django JWT authentication."""

from hmac import compare_digest
from typing import Annotated

from fastapi import Header, HTTPException, status

from uvse_api.core.config import get_settings


def require_pilot_access(
    x_uvse_migration_key: Annotated[str | None, Header(alias="X-UVSE-Migration-Key")] = None,
) -> None:
    settings = get_settings()
    if settings.environment not in {"local", "test"} or not settings.support_pilot_enabled:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not found")
    key = settings.support_pilot_key
    if key is None or len(key) < 32 or not settings.legacy_read_only_database_url:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Migration pilot unavailable",
        )
    if x_uvse_migration_key is None or not compare_digest(x_uvse_migration_key, key):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Unauthorized")
