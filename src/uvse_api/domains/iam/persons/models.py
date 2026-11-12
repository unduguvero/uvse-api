"""Stable verified-person records and retained identity-link evidence."""

from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    String,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base


class VerifiedPerson(Base):
    __tablename__ = "uvse_verified_person"
    __table_args__ = (
        CheckConstraint("state = 'active'", name="state"),
        CheckConstraint("verification_method = 'manual_photo_id'", name="verification_method"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    state: Mapped[str] = mapped_column(String(16), default="active", server_default="active")
    verification_method: Mapped[str] = mapped_column(String(32))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class IdentityPersonBinding(Base):
    """Current identity-to-person projection; immutable event rows retain every change."""

    __tablename__ = "uvse_identity_person_binding"
    __table_args__ = (
        UniqueConstraint("identity_id", name="uq_identity_person_identity"),
        UniqueConstraint("person_id", "identity_id", name="uq_identity_person_binding"),
        Index("ix_identity_person_person", "person_id"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    person_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_verified_person.id", ondelete="RESTRICT")
    )
    identity_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id", ondelete="RESTRICT"))
    linked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class IdentityLinkRequest(Base):
    __tablename__ = "uvse_identity_link_request"
    __table_args__ = (
        CheckConstraint("kind IN ('link','unlink')", name="kind"),
        CheckConstraint("state IN ('pending','accepted','declined')", name="state"),
        CheckConstraint("requester_id <> target_id", name="different_identities"),
        CheckConstraint("requester_audience IN ('client','admin')", name="requester_audience"),
        CheckConstraint("target_audience IN ('client','admin')", name="target_audience"),
        CheckConstraint("requester_audience <> target_audience", name="different_audiences"),
        CheckConstraint("expires_at > created_at", name="expiry"),
        Index(
            "uq_identity_link_request_pending_pair",
            "kind",
            "requester_id",
            "target_id",
            unique=True,
            postgresql_where=text("state = 'pending'"),
        ),
        Index("ix_identity_link_request_target", "target_id", "target_audience", "state"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    kind: Mapped[str] = mapped_column(String(16))
    state: Mapped[str] = mapped_column(String(16), default="pending", server_default="pending")
    requester_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id", ondelete="RESTRICT"))
    target_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id", ondelete="RESTRICT"))
    requester_audience: Mapped[str] = mapped_column(String(16))
    target_audience: Mapped[str] = mapped_column(String(16))
    person_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_verified_person.id", ondelete="RESTRICT")
    )
    audit_record_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT")
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    accepted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class IdentityPersonEvent(Base):
    __tablename__ = "uvse_identity_person_event"
    __table_args__ = (
        CheckConstraint("event_type IN ('linked','unlinked')", name="event_type"),
        CheckConstraint("audience IN ('client','admin')", name="audience"),
        UniqueConstraint(
            "request_id", "identity_id", name="uq_identity_person_event_request_identity"
        ),
        Index("ix_identity_person_event_timeline", "person_id", "created_at"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    person_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_verified_person.id", ondelete="RESTRICT")
    )
    identity_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id", ondelete="RESTRICT"))
    request_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_identity_link_request.id", ondelete="RESTRICT")
    )
    event_type: Mapped[str] = mapped_column(String(16))
    actor_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id", ondelete="RESTRICT"))
    audience: Mapped[str] = mapped_column(String(16))
    audit_record_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT")
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
