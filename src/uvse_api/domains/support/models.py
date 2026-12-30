"""Encrypted support case text and append-only conversation messages."""

from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    String,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base


class SupportCase(Base):
    __tablename__ = "uvse_support_case"
    __table_args__ = (
        CheckConstraint("state IN ('open','closed')", name="state"),
        CheckConstraint("version > 0", name="version"),
        CheckConstraint("updated_at >= created_at", name="updated_time"),
        Index("ix_support_case_owner_updated", "owner_id", "updated_at", "id"),
        Index(
            "ix_support_case_queue_updated",
            "state",
            "updated_at",
            "id",
            postgresql_where=text("state = 'open'"),
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    owner_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id", ondelete="RESTRICT"))
    subject_ciphertext: Mapped[str] = mapped_column(Text)
    state: Mapped[str] = mapped_column(String(8), server_default="open")
    version: Mapped[int] = mapped_column(server_default="1")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class SupportCaseMessage(Base):
    __tablename__ = "uvse_support_case_message"
    __table_args__ = (
        CheckConstraint("sender IN ('member','support')", name="sender"),
        CheckConstraint("case_version > 0", name="case_version"),
        UniqueConstraint("case_id", "case_version", name="uq_support_case_message_version"),
        Index("ix_support_case_message_history", "case_id", "case_version"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    case_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_support_case.id", ondelete="RESTRICT"))
    sender_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id", ondelete="RESTRICT"))
    sender: Mapped[str] = mapped_column(String(8))
    case_version: Mapped[int]
    body_ciphertext: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
