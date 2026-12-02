"""Add reference-only durable job state and lease fencing.

Revision ID: 0061_durable_reference_jobs
Revises: 0060_stk_callback_race_recovery
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0061_durable_reference_jobs"
down_revision: str | None = "0060_stk_callback_race_recovery"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "uvse_durable_job",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("job_type", sa.String(length=96), nullable=False),
        sa.Column("dedupe_key", sa.String(length=180), nullable=False),
        sa.Column("subject_type", sa.String(length=80), nullable=False),
        sa.Column("subject_id", sa.Uuid(), nullable=False),
        sa.Column("scope_id", sa.Uuid(), nullable=True),
        sa.Column("generation", sa.Integer(), nullable=True),
        sa.Column("status", sa.String(length=16), server_default="pending", nullable=False),
        sa.Column("attempts", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column(
            "available_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.Column("lease_token", sa.Uuid(), nullable=True),
        sa.Column("leased_until", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_error_code", sa.String(length=64), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.CheckConstraint(
            "status IN ('pending','leased','completed','dead_letter')",
            name=op.f("ck_uvse_durable_job_status"),
        ),
        sa.CheckConstraint("attempts >= 0", name=op.f("ck_uvse_durable_job_attempts")),
        sa.CheckConstraint(
            "(status = 'leased' AND lease_token IS NOT NULL AND leased_until IS NOT NULL) OR "
            "(status <> 'leased' AND lease_token IS NULL AND leased_until IS NULL)",
            name=op.f("ck_uvse_durable_job_lease"),
        ),
        sa.CheckConstraint(
            "(status = 'completed' AND completed_at IS NOT NULL) OR "
            "(status <> 'completed' AND completed_at IS NULL)",
            name=op.f("ck_uvse_durable_job_completion_time"),
        ),
        sa.CheckConstraint(
            "generation IS NULL OR generation > 0", name=op.f("ck_uvse_durable_job_generation")
        ),
        sa.CheckConstraint(
            "job_type ~ '^[a-z][a-z0-9_.:-]{0,95}$'", name=op.f("ck_uvse_durable_job_job_type")
        ),
        sa.CheckConstraint(
            "dedupe_key ~ '^[a-z][a-z0-9_.:-]{0,179}$'",
            name=op.f("ck_uvse_durable_job_dedupe_key"),
        ),
        sa.CheckConstraint(
            "subject_type ~ '^[a-z][a-z0-9_.:-]{0,79}$'",
            name=op.f("ck_uvse_durable_job_subject_type"),
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("job_type", "dedupe_key", name="uq_uvse_durable_job_stable_key"),
    )
    op.create_index(
        "ix_uvse_durable_job_due",
        "uvse_durable_job",
        ["status", "available_at", "job_type"],
    )


def downgrade() -> None:
    op.execute(
        """DO $$ BEGIN
          IF EXISTS (SELECT 1 FROM uvse_durable_job) THEN
            RAISE EXCEPTION 'durable job history must be retained before downgrade'
              USING ERRCODE = '23514';
          END IF;
        END $$"""
    )
    op.drop_index("ix_uvse_durable_job_due", table_name="uvse_durable_job")
    op.drop_table("uvse_durable_job")
