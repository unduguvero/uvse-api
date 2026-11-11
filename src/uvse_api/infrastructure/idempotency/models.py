"""One durable safe command response per principal/operation/key digest."""

from datetime import datetime
from uuid import UUID, uuid4

from pydantic import JsonValue
from sqlalchemy import CheckConstraint, DateTime, String, UniqueConstraint, func
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base


class IdempotencyRecord(Base):
    __tablename__ = "uvse_idempotency_record"
    __table_args__ = (
        UniqueConstraint(
            "principal_id", "operation", "key_digest", name="uq_uvse_idempotency_command"
        ),
        CheckConstraint("status_code BETWEEN 200 AND 299", name="status_code"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    principal_id: Mapped[UUID]
    operation: Mapped[str] = mapped_column(String(120))
    key_digest: Mapped[str] = mapped_column(String(64))
    fingerprint: Mapped[str] = mapped_column(String(64))
    status_code: Mapped[int]
    response: Mapped[dict[str, JsonValue]] = mapped_column(JSONB)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
