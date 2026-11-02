"""Independent editable contact/profile values; no email or credential fields."""

from datetime import datetime
from uuid import UUID

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, String, func
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base


class Profile(Base):
    __tablename__ = "uvse_profile"
    __table_args__ = (
        CheckConstraint(
            "first_name = btrim(first_name) AND length(first_name) BETWEEN 1 AND 80",
            name="first_name",
        ),
        CheckConstraint(
            "last_name = btrim(last_name) AND length(last_name) BETWEEN 1 AND 80", name="last_name"
        ),
        CheckConstraint(
            "middle_name IS NULL OR (middle_name = btrim(middle_name) AND length(middle_name) BETWEEN 1 AND 80)",
            name="middle_name",
        ),
        CheckConstraint("phone ~ '^\\+[1-9][0-9]{7,14}$'", name="phone"),
        CheckConstraint("revision > 0", name="revision"),
    )
    user_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_identity.id", ondelete="RESTRICT"), primary_key=True
    )
    first_name: Mapped[str] = mapped_column(String(80))
    middle_name: Mapped[str | None] = mapped_column(String(80))
    last_name: Mapped[str] = mapped_column(String(80))
    phone: Mapped[str] = mapped_column(String(16))
    revision: Mapped[int]
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
