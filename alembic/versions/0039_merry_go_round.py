"""Add immutable Group merry-go-round roster and round records.

Revision ID: 0039_merry_go_round
Revises: 0038_contribution_recurrence
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0039_merry_go_round"
down_revision: str | None = "0038_contribution_recurrence"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "uvse_finance_merry_go_round_recipient",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("program_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("position", sa.Integer(), nullable=False),
        sa.Column("membership_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("identity_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("approved_by", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("approved_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.ForeignKeyConstraint(
            ["program_id"], ["uvse_finance_contribution_program.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["membership_id", "identity_id"],
            ["uvse_membership.id", "uvse_membership.user_id"],
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(["approved_by"], ["uvse_identity.id"], ondelete="RESTRICT"),
        sa.CheckConstraint("position > 0", name="position"),
        sa.UniqueConstraint("program_id", "position", name="uq_mgr_program_position"),
        sa.UniqueConstraint("program_id", "membership_id", name="uq_mgr_program_membership"),
        sa.UniqueConstraint("program_id", "id", name="uq_mgr_program_recipient"),
    )
    op.create_index(
        "ix_uvse_merry_go_round_recipient_identity",
        "uvse_finance_merry_go_round_recipient",
        ["identity_id", "program_id"],
    )
    op.create_table(
        "uvse_finance_merry_go_round_round",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("program_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("cycle_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("round_number", sa.Integer(), nullable=False),
        sa.Column("recipient_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("state", sa.String(24), server_default="collecting", nullable=False),
        sa.Column("completed_at", sa.DateTime(timezone=True)),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.ForeignKeyConstraint(
            ["program_id"], ["uvse_finance_contribution_program.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["cycle_id"], ["uvse_finance_contribution_cycle.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["program_id", "recipient_id"],
            [
                "uvse_finance_merry_go_round_recipient.program_id",
                "uvse_finance_merry_go_round_recipient.id",
            ],
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint("round_number > 0", name="round_number"),
        sa.CheckConstraint(
            "state IN ('collecting','release_pending','completed','cancelled')", name="state"
        ),
        sa.UniqueConstraint("cycle_id", name="uq_mgr_round_cycle"),
        sa.UniqueConstraint("program_id", "round_number", name="uq_mgr_round_number"),
    )
    op.create_index(
        "ix_uvse_merry_go_round_program_state",
        "uvse_finance_merry_go_round_round",
        ["program_id", "state"],
    )


def downgrade() -> None:
    bind = op.get_bind()
    has_history = bind.scalar(
        sa.text(
            "SELECT EXISTS (SELECT 1 FROM uvse_finance_merry_go_round_recipient) "
            "OR EXISTS (SELECT 1 FROM uvse_finance_merry_go_round_round)"
        )
    )
    if has_history:
        raise RuntimeError("Merry-go-round roster history cannot be safely downgraded")
    op.drop_index(
        "ix_uvse_merry_go_round_program_state",
        table_name="uvse_finance_merry_go_round_round",
    )
    op.drop_table("uvse_finance_merry_go_round_round")
    op.drop_index(
        "ix_uvse_merry_go_round_recipient_identity",
        table_name="uvse_finance_merry_go_round_recipient",
    )
    op.drop_table("uvse_finance_merry_go_round_recipient")
