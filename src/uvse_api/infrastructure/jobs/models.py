"""Reference-only durable jobs and schedule cursors with fenced worker leases."""

from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    Index,
    Integer,
    String,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base


class DurableJob(Base):
    __tablename__ = "uvse_durable_job"
    __table_args__ = (
        CheckConstraint("status IN ('pending','leased','completed','dead_letter')", name="status"),
        CheckConstraint("attempts >= 0", name="attempts"),
        CheckConstraint("lease_generation >= 0", name="lease_generation"),
        CheckConstraint("priority BETWEEN 0 AND 100", name="priority"),
        CheckConstraint("payload_schema_version = 1", name="payload_schema_version"),
        CheckConstraint(
            "lease_owner IS NULL OR lease_owner ~ '^[a-z][a-z0-9_.:-]{0,95}$'",
            name="lease_owner",
        ),
        CheckConstraint(
            "last_error_code IS NULL OR last_error_code IN "
            "('temporary_unavailable','permanent_rejection','dependency_unavailable',"
            "'handler_failed','attempts_exhausted')",
            name="last_error_code",
        ),
        CheckConstraint(
            "result_type IS NULL OR result_type ~ '^[a-z][a-z0-9_.:-]{0,79}$'",
            name="result_type",
        ),
        CheckConstraint("job_type ~ '^[a-z][a-z0-9_.:-]{0,95}$'", name="job_type"),
        CheckConstraint("dedupe_key ~ '^[a-z][a-z0-9_.:-]{0,179}$'", name="dedupe_key"),
        CheckConstraint("subject_type ~ '^[a-z][a-z0-9_.:-]{0,79}$'", name="subject_type"),
        CheckConstraint(
            "(status = 'leased' AND lease_token IS NOT NULL AND leased_until IS NOT NULL "
            "AND lease_owner IS NOT NULL AND heartbeat_at IS NOT NULL) OR "
            "(status <> 'leased' AND lease_token IS NULL AND leased_until IS NULL "
            "AND lease_owner IS NULL AND heartbeat_at IS NULL)",
            name="lease",
        ),
        CheckConstraint(
            "(status = 'completed' AND completed_at IS NOT NULL) OR "
            "(status <> 'completed' AND completed_at IS NULL)",
            name="completion_time",
        ),
        CheckConstraint("generation IS NULL OR generation > 0", name="generation"),
        CheckConstraint(
            "(result_type IS NULL AND result_id IS NULL) OR "
            "(status = 'completed' AND result_type IS NOT NULL AND result_id IS NOT NULL)",
            name="result_reference",
        ),
        UniqueConstraint("job_type", "dedupe_key", name="uq_uvse_durable_job_stable_key"),
        Index("ix_uvse_durable_job_due", "status", "next_attempt_at", "priority", "job_type"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    job_type: Mapped[str] = mapped_column(String(96), nullable=False)
    dedupe_key: Mapped[str] = mapped_column(String(180), nullable=False)
    subject_type: Mapped[str] = mapped_column(String(80), nullable=False)
    subject_id: Mapped[UUID] = mapped_column(nullable=False)
    scope_id: Mapped[UUID | None] = mapped_column(nullable=True)
    generation: Mapped[int | None] = mapped_column(Integer, nullable=True)
    payload_schema_version: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default=text("1")
    )
    priority: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    correlation_id: Mapped[UUID] = mapped_column(nullable=False, default=uuid4)
    status: Mapped[str] = mapped_column(String(16), nullable=False, server_default="pending")
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    scheduled_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    next_attempt_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    lease_token: Mapped[UUID | None] = mapped_column(nullable=True)
    lease_generation: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    lease_owner: Mapped[str | None] = mapped_column(String(96), nullable=True)
    leased_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    heartbeat_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error_code: Mapped[str | None] = mapped_column(String(64), nullable=True)
    result_type: Mapped[str | None] = mapped_column(String(80), nullable=True)
    result_id: Mapped[UUID | None] = mapped_column(nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class DurableSchedule(Base):
    __tablename__ = "uvse_durable_schedule"
    __table_args__ = (
        CheckConstraint("interval_seconds BETWEEN 1 AND 31536000", name="interval_seconds"),
        CheckConstraint("cursor >= 0", name="cursor"),
        CheckConstraint("generation IS NULL OR generation > 0", name="generation"),
        CheckConstraint("payload_schema_version = 1", name="payload_schema_version"),
        CheckConstraint("priority BETWEEN 0 AND 100", name="priority"),
        CheckConstraint("schedule_key ~ '^[a-z][a-z0-9_.:-]{0,119}$'", name="schedule_key"),
        CheckConstraint("job_type ~ '^[a-z][a-z0-9_.:-]{0,95}$'", name="job_type"),
        CheckConstraint("subject_type ~ '^[a-z][a-z0-9_.:-]{0,79}$'", name="subject_type"),
        UniqueConstraint("schedule_key", name="uq_uvse_durable_schedule_key"),
        Index("ix_uvse_durable_schedule_due", "enabled", "next_run_at"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    schedule_key: Mapped[str] = mapped_column(String(120), nullable=False)
    job_type: Mapped[str] = mapped_column(String(96), nullable=False)
    subject_type: Mapped[str] = mapped_column(String(80), nullable=False)
    subject_id: Mapped[UUID] = mapped_column(nullable=False)
    scope_id: Mapped[UUID | None] = mapped_column(nullable=True)
    generation: Mapped[int | None] = mapped_column(Integer, nullable=True)
    payload_schema_version: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default=text("1")
    )
    priority: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    start_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    interval_seconds: Mapped[int] = mapped_column(Integer, nullable=False)
    cursor: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    next_run_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_scheduled_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("true"))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
