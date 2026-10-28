"""SELECT-only Django UserSession evidence; no ORM mapping or migration ownership."""

from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy import Engine, text

from uvse_api.domains.iam.authentication.legacy_policy import LegacySessionEvidence
from uvse_api.domains.iam.contracts import Audience

_LOOKUP = text(
    """
    SELECT
        s.id AS session_id,
        s.user_id AS user_id,
        s.jwt_token_id AS jti,
        s.audience AS audience,
        s.expires_at AS expires_at,
        s.status AS status,
        s.is_suspicious AS is_suspicious,
        u.is_active AS user_is_active,
        u.is_mfa_setup_complete AS mfa_setup_complete,
        u.account_deletion_requested_at IS NOT NULL AS account_deletion_requested,
        p.id IS NOT NULL AS profile_exists
    FROM users_usersession AS s
    JOIN users_customuser AS u ON u.id = s.user_id
    LEFT JOIN users_profile AS p ON p.user_id = u.id
    WHERE s.user_id = :user_id AND s.jwt_token_id = :jti
    LIMIT 2
    """
)


class DjangoReadOnlySessionReader:
    """A caller-injected engine must connect using an independently SELECT-only role."""

    def __init__(self, engine: Engine) -> None:
        self._engine = engine

    def lookup(self, user_id: UUID, jti: str) -> LegacySessionEvidence | None:
        if not jti or len(jti) > 100:
            return None
        bound_user_id: UUID | str = (
            user_id if self._engine.dialect.name == "postgresql" else str(user_id)
        )
        with self._engine.connect() as connection:
            if connection.dialect.name == "postgresql":
                connection.exec_driver_sql("SET TRANSACTION READ ONLY")
            rows = connection.execute(
                _LOOKUP, {"user_id": bound_user_id, "jti": jti}
            ).mappings().all()
        if len(rows) != 1:
            return None
        row = rows[0]
        try:
            expiry = row["expires_at"]
            if isinstance(expiry, str):
                expiry = datetime.fromisoformat(expiry)
            if not isinstance(expiry, datetime):
                return None
            # Django USE_TZ stores UTC-naive timestamps in SQLite test databases.
            if self._engine.dialect.name == "sqlite" and expiry.tzinfo is None:
                expiry = expiry.replace(tzinfo=UTC)
            return LegacySessionEvidence(
                session_id=UUID(str(row["session_id"])),
                user_id=UUID(str(row["user_id"])),
                jti=str(row["jti"]),
                audience=Audience(row["audience"]),
                expires_at=expiry,
                status=row["status"],
                is_suspicious=bool(row["is_suspicious"]),
                user_is_active=bool(row["user_is_active"]),
                profile_exists=bool(row["profile_exists"]),
                mfa_setup_complete=bool(row["mfa_setup_complete"]),
                account_deletion_requested=bool(row["account_deletion_requested"]),
            )
        except (KeyError, TypeError, ValueError):
            return None
