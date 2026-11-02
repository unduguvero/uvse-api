"""Publication/consent records are append-only; only effective pointers mutate.

PostgreSQL immutable-table enforcement is installed by the owned migration.
"""

from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    String,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base


class LegalDocument(Base):
    __tablename__ = "uvse_legal_document"
    __table_args__ = (
        UniqueConstraint("document_type", "version", name="uq_legal_document_type_version"),
        UniqueConstraint("id", "document_type", name="uq_legal_document_id_type"),
        UniqueConstraint(
            "id",
            "document_type",
            "version",
            "content_hash",
            name="uq_legal_document_exact_reference",
        ),
        CheckConstraint(
            "document_type IN ('privacy_policy','terms_of_service')", name="document_type"
        ),
        CheckConstraint(
            "version = btrim(version) AND length(version) BETWEEN 1 AND 64", name="version"
        ),
        CheckConstraint("title = btrim(title) AND length(title) BETWEEN 1 AND 200", name="title"),
        CheckConstraint(
            "length(btrim(content)) > 0 AND octet_length(content) <= 1048576", name="content"
        ),
        CheckConstraint("content_hash ~ '^[0-9a-f]{64}$'", name="content_hash"),
        CheckConstraint("length(reason_code) BETWEEN 1 AND 64", name="reason_code"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    document_type: Mapped[str] = mapped_column(String(32))
    version: Mapped[str] = mapped_column(String(64))
    content_hash: Mapped[str] = mapped_column(String(64))
    title: Mapped[str] = mapped_column(String(200))
    content: Mapped[str] = mapped_column(Text)
    published_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
    operator_id: Mapped[UUID]
    reason_code: Mapped[str] = mapped_column(String(64))
    request_id: Mapped[UUID]


class CurrentLegal(Base):
    __tablename__ = "uvse_current_legal"
    __table_args__ = (
        ForeignKeyConstraint(
            ["document_id", "document_type"],
            ["uvse_legal_document.id", "uvse_legal_document.document_type"],
            name="fk_current_legal_document_type",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "document_type IN ('privacy_policy','terms_of_service')", name="document_type"
        ),
    )

    document_type: Mapped[str] = mapped_column(String(32), primary_key=True)
    document_id: Mapped[UUID]


class ConsentEvidence(Base):
    __tablename__ = "uvse_consent_evidence"
    __table_args__ = (
        ForeignKeyConstraint(
            ["document_id", "document_type", "version", "content_hash"],
            [
                "uvse_legal_document.id",
                "uvse_legal_document.document_type",
                "uvse_legal_document.version",
                "uvse_legal_document.content_hash",
            ],
            name="fk_consent_exact_legal_reference",
            ondelete="RESTRICT",
        ),
        UniqueConstraint("user_id", "document_id", name="uq_consent_user_document"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    user_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_identity.id", ondelete="RESTRICT"), index=True
    )
    document_id: Mapped[UUID]
    document_type: Mapped[str] = mapped_column(String(32))
    version: Mapped[str] = mapped_column(String(64))
    content_hash: Mapped[str] = mapped_column(String(64))
    accepted_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
    request_id: Mapped[UUID]
