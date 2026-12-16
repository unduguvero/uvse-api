"""Owned, audience-bound sessions; no bearer secrets are stored."""

from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    String,
    UniqueConstraint,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base


class IdentitySession(Base):
    __tablename__ = "uvse_session"
    __table_args__ = (
        UniqueConstraint("id", "user_id", name="uq_session_id_user"),
        UniqueConstraint(
            "id",
            "user_id",
            "audience",
            "purpose",
            "security_version",
            name="uq_session_refresh_owner",
        ),
        CheckConstraint("credential_generation > 0", name="credential_generation"),
        CheckConstraint("audience IN ('client','admin')", name="audience"),
        CheckConstraint(
            "purpose IN ('onboarding','business','activation_recovery','former_member')",
            name="purpose",
        ),
        CheckConstraint("security_version > 0", name="security_version"),
        CheckConstraint("token_digest ~ '^[0-9a-f]{64}$'", name="token_digest"),
        CheckConstraint("expires_at > created_at", name="expiry"),
        CheckConstraint("revoked_at IS NULL OR revoked_at >= created_at", name="revocation_time"),
        CheckConstraint(
            "(purpose IN ('onboarding','activation_recovery') AND assignment_id IS NULL AND platform_grant_id IS NULL "
            "AND membership_id IS NULL) OR "
            "(purpose = 'business' AND audience = 'admin' AND membership_id IS NULL AND "
            "((assignment_id IS NOT NULL AND platform_grant_id IS NULL) OR "
            "(assignment_id IS NULL AND platform_grant_id IS NOT NULL))) OR "
            "(purpose = 'business' AND audience = 'client' AND membership_id IS NOT NULL "
            "AND assignment_id IS NULL AND platform_grant_id IS NULL) OR "
            "(purpose = 'former_member' AND audience = 'client' AND assignment_id IS NULL "
            "AND platform_grant_id IS NULL AND membership_id IS NULL)",
            name="authority_binding",
        ),
        ForeignKeyConstraint(
            ["assignment_id", "user_id"],
            ["uvse_admin_assignment.id", "uvse_admin_assignment.user_id"],
        ),
        ForeignKeyConstraint(
            ["platform_grant_id", "user_id"],
            ["uvse_platform_grant.id", "uvse_platform_grant.user_id"],
        ),
        ForeignKeyConstraint(
            ["membership_id", "user_id"],
            ["uvse_membership.id", "uvse_membership.user_id"],
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    user_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id"), index=True)
    token_digest: Mapped[str] = mapped_column(String(64), unique=True)
    audience: Mapped[str] = mapped_column(String(16))
    purpose: Mapped[str] = mapped_column(String(32))
    security_version: Mapped[int]
    credential_generation: Mapped[int] = mapped_column(BigInteger, default=1, server_default="1")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    assignment_id: Mapped[UUID | None]
    platform_grant_id: Mapped[UUID | None]
    membership_id: Mapped[UUID | None]
