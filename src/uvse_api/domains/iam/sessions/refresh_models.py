"""Owned refresh lineage: only digests, immutable owner snapshots and real deadlines."""

from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    String,
    UniqueConstraint,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base


class RefreshFamily(Base):
    __tablename__ = "uvse_refresh_family"
    __table_args__ = (
        ForeignKeyConstraint(
            ["session_id", "user_id", "audience", "purpose", "security_version"],
            [
                "uvse_session.id",
                "uvse_session.user_id",
                "uvse_session.audience",
                "uvse_session.purpose",
                "uvse_session.security_version",
            ],
            name="fk_refresh_family_session_owner",
        ),
        ForeignKeyConstraint(
            ["factor_id", "user_id"],
            ["uvse_mfa_factor.id", "uvse_mfa_factor.user_id"],
            name="fk_refresh_family_factor_owner",
        ),
        CheckConstraint("purpose = 'business'", name="purpose"),
        CheckConstraint("audience IN ('client','admin')", name="audience"),
        CheckConstraint(
            "security_version > 0 AND factor_revision > 0 AND version > 0", name="versions"
        ),
        CheckConstraint(
            "authenticated_at <= created_at AND created_at < idle_expires_at AND idle_expires_at <= absolute_expires_at",
            name="deadlines",
        ),
        CheckConstraint(
            "last_refreshed_at >= created_at AND last_refreshed_at < idle_expires_at",
            name="last_refresh",
        ),
        CheckConstraint("(revoked_at IS NULL) = (revocation_reason IS NULL)", name="revocation"),
        CheckConstraint("revoked_at IS NULL OR revoked_at >= created_at", name="revocation_time"),
        CheckConstraint(
            "revocation_reason IS NULL OR revocation_reason IN ('refresh_reused','user_revoked','security_changed')",
            name="reason",
        ),
        CheckConstraint(
            "device_platform IS NULL OR device_platform IN ('android','ios','web')", name="platform"
        ),
        Index("ix_refresh_family_user_audience", "user_id", "audience", "created_at", "id"),
    )
    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    session_id: Mapped[UUID] = mapped_column(unique=True)
    user_id: Mapped[UUID]
    audience: Mapped[str] = mapped_column(String(16))
    purpose: Mapped[str] = mapped_column(String(16), default="business", server_default="business")
    security_version: Mapped[int]
    factor_id: Mapped[UUID]
    factor_revision: Mapped[int]
    authenticated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    absolute_expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    idle_expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    last_refreshed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    version: Mapped[int] = mapped_column(BigInteger, default=1, server_default="1")
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revocation_reason: Mapped[str | None] = mapped_column(String(32))
    device_id: Mapped[UUID | None]
    device_label: Mapped[str | None] = mapped_column(String(80))
    device_platform: Mapped[str | None] = mapped_column(String(16))


class RefreshToken(Base):
    __tablename__ = "uvse_refresh_token"
    __table_args__ = (
        UniqueConstraint("family_id", "generation", name="uq_refresh_token_generation"),
        UniqueConstraint("id", "family_id", "generation", name="uq_refresh_token_parent_owner"),
        ForeignKeyConstraint(
            ["parent_id", "family_id", "parent_generation"],
            [
                "uvse_refresh_token.id",
                "uvse_refresh_token.family_id",
                "uvse_refresh_token.generation",
            ],
            name="fk_refresh_token_parent_owner",
        ),
        CheckConstraint("generation > 0", name="generation"),
        CheckConstraint(
            "(generation = 1 AND parent_id IS NULL AND parent_generation IS NULL) OR (generation > 1 AND parent_id IS NOT NULL AND parent_generation IS NOT NULL AND parent_generation = generation - 1)",
            name="lineage",
        ),
        CheckConstraint("token_digest ~ '^[0-9a-f]{64}$'", name="digest"),
        CheckConstraint("expires_at > created_at", name="expiry"),
        CheckConstraint(
            "consumed_at IS NULL OR (consumed_at >= created_at AND consumed_at < expires_at)",
            name="consumption",
        ),
        Index(
            "uq_refresh_token_current",
            "family_id",
            unique=True,
            postgresql_where=text("consumed_at IS NULL"),
        ),
    )
    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    family_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_refresh_family.id"))
    generation: Mapped[int] = mapped_column(BigInteger)
    token_digest: Mapped[str] = mapped_column(String(64), unique=True)
    parent_id: Mapped[UUID | None] = mapped_column(unique=True)
    parent_generation: Mapped[int | None] = mapped_column(BigInteger)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    consumed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
