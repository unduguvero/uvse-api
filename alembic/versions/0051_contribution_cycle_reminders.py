"""Add durable participant-scoped contribution cycle reminders.

Revision ID: 0051_cycle_reminders
Revises: 0050_contrib_decline
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0051_cycle_reminders"
down_revision: str | None = "0050_contrib_decline"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "uvse_finance_contribution_cycle_reminder",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("cycle_participation_id", sa.Uuid(), nullable=False),
        sa.Column("due_at_snapshot", sa.DateTime(timezone=True), nullable=False),
        sa.Column("lead_time_seconds", sa.Integer(), nullable=False),
        sa.Column("scheduled_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("state", sa.String(length=16), server_default="pending", nullable=False),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.CheckConstraint(
            "lead_time_seconds IN (259200,86400,21600,3600)",
            name=op.f("ck_uvse_finance_contribution_cycle_reminder_lead_time"),
        ),
        sa.CheckConstraint(
            "state IN ('pending','completed','skipped')",
            name=op.f("ck_uvse_finance_contribution_cycle_reminder_state"),
        ),
        sa.CheckConstraint(
            "(state = 'pending' AND completed_at IS NULL) OR "
            "(state IN ('completed','skipped') AND completed_at IS NOT NULL)",
            name=op.f("ck_uvse_finance_contribution_cycle_reminder_completion"),
        ),
        sa.ForeignKeyConstraint(
            ["cycle_participation_id"],
            ["uvse_finance_contribution_cycle_participation.id"],
            ondelete="RESTRICT",
            name=op.f("fk_cycle_reminder_participation"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_uvse_finance_contribution_cycle_reminder")),
        sa.UniqueConstraint(
            "cycle_participation_id",
            "due_at_snapshot",
            "lead_time_seconds",
            name=op.f("uq_cycle_reminder_stage"),
        ),
    )
    op.create_index(
        "ix_uvse_finance_contribution_cycle_reminder_due",
        "uvse_finance_contribution_cycle_reminder",
        ["state", "scheduled_at", "id"],
    )


def downgrade() -> None:
    op.execute(
        "DO $$ BEGIN IF EXISTS (SELECT 1 FROM uvse_finance_contribution_cycle_reminder) THEN "
        "RAISE EXCEPTION 'contribution cycle reminder history must be retained before downgrade'; "
        "END IF; END $$"
    )
    op.drop_index(
        "ix_uvse_finance_contribution_cycle_reminder_due",
        table_name="uvse_finance_contribution_cycle_reminder",
    )
    op.drop_table("uvse_finance_contribution_cycle_reminder")
