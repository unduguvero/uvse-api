"""Add durable schedule cursors, worker heartbeats and lease generations.

Revision ID: 0062_durable_jobs_leases
Revises: 0061_durable_reference_jobs
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0062_durable_jobs_leases"
down_revision: str | None = "0061_durable_reference_jobs"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute(
        """DO $$ BEGIN
          IF EXISTS (SELECT 1 FROM uvse_durable_job WHERE status = 'leased') THEN
            RAISE EXCEPTION 'wait for active durable job leases before upgrading their fence schema'
              USING ERRCODE = '23514';
          END IF;
        END $$"""
    )
    op.alter_column(
        "uvse_durable_job",
        "available_at",
        new_column_name="next_attempt_at",
        existing_type=sa.DateTime(timezone=True),
        existing_nullable=False,
    )
    op.add_column(
        "uvse_durable_job",
        sa.Column("scheduled_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.execute(
        "UPDATE uvse_durable_job SET scheduled_at = next_attempt_at WHERE scheduled_at IS NULL"
    )
    op.alter_column(
        "uvse_durable_job",
        "scheduled_at",
        existing_type=sa.DateTime(timezone=True),
        nullable=False,
    )

    op.add_column(
        "uvse_durable_job",
        sa.Column(
            "payload_schema_version", sa.Integer(), server_default=sa.text("1"), nullable=False
        ),
    )
    op.add_column(
        "uvse_durable_job",
        sa.Column("priority", sa.Integer(), server_default=sa.text("0"), nullable=False),
    )
    op.add_column(
        "uvse_durable_job",
        sa.Column("lease_generation", sa.Integer(), server_default=sa.text("0"), nullable=False),
    )
    op.add_column("uvse_durable_job", sa.Column("lease_owner", sa.String(length=96), nullable=True))
    op.add_column(
        "uvse_durable_job", sa.Column("heartbeat_at", sa.DateTime(timezone=True), nullable=True)
    )
    op.add_column("uvse_durable_job", sa.Column("correlation_id", sa.Uuid(), nullable=True))
    op.execute("UPDATE uvse_durable_job SET correlation_id = id WHERE correlation_id IS NULL")
    op.alter_column(
        "uvse_durable_job",
        "correlation_id",
        existing_type=sa.Uuid(),
        nullable=False,
    )
    op.add_column("uvse_durable_job", sa.Column("result_type", sa.String(length=80), nullable=True))
    op.add_column("uvse_durable_job", sa.Column("result_id", sa.Uuid(), nullable=True))

    op.drop_constraint(op.f("ck_uvse_durable_job_lease"), "uvse_durable_job", type_="check")
    op.create_check_constraint(
        op.f("ck_uvse_durable_job_lease"),
        "uvse_durable_job",
        "(status = 'leased' AND lease_token IS NOT NULL AND leased_until IS NOT NULL "
        "AND lease_owner IS NOT NULL AND heartbeat_at IS NOT NULL) OR "
        "(status <> 'leased' AND lease_token IS NULL AND leased_until IS NULL "
        "AND lease_owner IS NULL AND heartbeat_at IS NULL)",
    )
    op.create_check_constraint(
        op.f("ck_uvse_durable_job_lease_generation"),
        "uvse_durable_job",
        "lease_generation >= 0",
    )
    op.create_check_constraint(
        op.f("ck_uvse_durable_job_priority"),
        "uvse_durable_job",
        "priority BETWEEN 0 AND 100",
    )
    op.create_check_constraint(
        op.f("ck_uvse_durable_job_payload_schema_version"),
        "uvse_durable_job",
        "payload_schema_version = 1",
    )
    op.create_check_constraint(
        op.f("ck_uvse_durable_job_lease_owner"),
        "uvse_durable_job",
        "lease_owner IS NULL OR lease_owner ~ '^[a-z][a-z0-9_.:-]{0,95}$'",
    )
    op.create_check_constraint(
        op.f("ck_uvse_durable_job_last_error_code"),
        "uvse_durable_job",
        "last_error_code IS NULL OR last_error_code IN "
        "('temporary_unavailable','permanent_rejection','dependency_unavailable',"
        "'handler_failed','attempts_exhausted')",
    )
    op.create_check_constraint(
        op.f("ck_uvse_durable_job_result_reference"),
        "uvse_durable_job",
        "(result_type IS NULL AND result_id IS NULL) OR "
        "(status = 'completed' AND result_type IS NOT NULL AND result_id IS NOT NULL)",
    )
    op.create_check_constraint(
        op.f("ck_uvse_durable_job_result_type"),
        "uvse_durable_job",
        "result_type IS NULL OR result_type ~ '^[a-z][a-z0-9_.:-]{0,79}$'",
    )

    op.drop_index("ix_uvse_durable_job_due", table_name="uvse_durable_job")
    op.create_index(
        "ix_uvse_durable_job_due",
        "uvse_durable_job",
        ["status", "next_attempt_at", "priority", "job_type"],
    )

    op.create_table(
        "uvse_durable_schedule",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("schedule_key", sa.String(length=120), nullable=False),
        sa.Column("job_type", sa.String(length=96), nullable=False),
        sa.Column("subject_type", sa.String(length=80), nullable=False),
        sa.Column("subject_id", sa.Uuid(), nullable=False),
        sa.Column("scope_id", sa.Uuid(), nullable=True),
        sa.Column("generation", sa.Integer(), nullable=True),
        sa.Column(
            "payload_schema_version", sa.Integer(), server_default=sa.text("1"), nullable=False
        ),
        sa.Column("priority", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("start_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("interval_seconds", sa.Integer(), nullable=False),
        sa.Column("cursor", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("next_run_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_scheduled_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("enabled", sa.Boolean(), server_default=sa.text("true"), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.CheckConstraint(
            "interval_seconds BETWEEN 1 AND 31536000",
            name=op.f("ck_uvse_durable_schedule_interval_seconds"),
        ),
        sa.CheckConstraint("cursor >= 0", name=op.f("ck_uvse_durable_schedule_cursor")),
        sa.CheckConstraint(
            "generation IS NULL OR generation > 0",
            name=op.f("ck_uvse_durable_schedule_generation"),
        ),
        sa.CheckConstraint(
            "payload_schema_version = 1",
            name=op.f("ck_uvse_durable_schedule_payload_schema_version"),
        ),
        sa.CheckConstraint(
            "priority BETWEEN 0 AND 100", name=op.f("ck_uvse_durable_schedule_priority")
        ),
        sa.CheckConstraint(
            "schedule_key ~ '^[a-z][a-z0-9_.:-]{0,119}$'",
            name=op.f("ck_uvse_durable_schedule_schedule_key"),
        ),
        sa.CheckConstraint(
            "job_type ~ '^[a-z][a-z0-9_.:-]{0,95}$'",
            name=op.f("ck_uvse_durable_schedule_job_type"),
        ),
        sa.CheckConstraint(
            "subject_type ~ '^[a-z][a-z0-9_.:-]{0,79}$'",
            name=op.f("ck_uvse_durable_schedule_subject_type"),
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("schedule_key", name="uq_uvse_durable_schedule_key"),
    )
    op.create_index(
        "ix_uvse_durable_schedule_due",
        "uvse_durable_schedule",
        ["enabled", "next_run_at"],
    )


def downgrade() -> None:
    op.execute(
        """DO $$ BEGIN
          IF EXISTS (SELECT 1 FROM uvse_durable_schedule)
             OR EXISTS (SELECT 1 FROM uvse_durable_job) THEN
            RAISE EXCEPTION 'durable schedule and job history must be retained before downgrade'
              USING ERRCODE = '23514';
          END IF;
        END $$"""
    )
    op.drop_index("ix_uvse_durable_schedule_due", table_name="uvse_durable_schedule")
    op.drop_table("uvse_durable_schedule")
    op.drop_index("ix_uvse_durable_job_due", table_name="uvse_durable_job")
    op.drop_constraint(
        op.f("ck_uvse_durable_job_result_reference"), "uvse_durable_job", type_="check"
    )
    op.drop_constraint(
        op.f("ck_uvse_durable_job_payload_schema_version"),
        "uvse_durable_job",
        type_="check",
    )
    op.drop_constraint(op.f("ck_uvse_durable_job_result_type"), "uvse_durable_job", type_="check")
    op.drop_constraint(
        op.f("ck_uvse_durable_job_last_error_code"), "uvse_durable_job", type_="check"
    )
    op.drop_constraint(op.f("ck_uvse_durable_job_lease_owner"), "uvse_durable_job", type_="check")
    op.drop_constraint(op.f("ck_uvse_durable_job_priority"), "uvse_durable_job", type_="check")
    op.drop_constraint(
        op.f("ck_uvse_durable_job_lease_generation"),
        "uvse_durable_job",
        type_="check",
    )
    op.drop_constraint(op.f("ck_uvse_durable_job_lease"), "uvse_durable_job", type_="check")
    op.create_check_constraint(
        op.f("ck_uvse_durable_job_lease"),
        "uvse_durable_job",
        "(status = 'leased' AND lease_token IS NOT NULL AND leased_until IS NOT NULL) OR "
        "(status <> 'leased' AND lease_token IS NULL AND leased_until IS NULL)",
    )
    op.drop_column("uvse_durable_job", "result_id")
    op.drop_column("uvse_durable_job", "result_type")
    op.drop_column("uvse_durable_job", "correlation_id")
    op.drop_column("uvse_durable_job", "heartbeat_at")
    op.drop_column("uvse_durable_job", "lease_owner")
    op.drop_column("uvse_durable_job", "lease_generation")
    op.drop_column("uvse_durable_job", "priority")
    op.drop_column("uvse_durable_job", "payload_schema_version")
    op.drop_column("uvse_durable_job", "scheduled_at")
    op.alter_column(
        "uvse_durable_job",
        "next_attempt_at",
        new_column_name="available_at",
        existing_type=sa.DateTime(timezone=True),
        existing_nullable=False,
    )
    op.create_index(
        "ix_uvse_durable_job_due",
        "uvse_durable_job",
        ["status", "available_at", "job_type"],
    )
