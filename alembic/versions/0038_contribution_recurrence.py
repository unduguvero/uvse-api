"""Add immutable cycle participant snapshots for recurring programs.

Revision ID: 0038_contribution_recurrence
Revises: 0037_contribution_extensions
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0038_contribution_recurrence"
down_revision: str | None = "0037_contribution_extensions"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "uvse_finance_contribution_cycle_participation",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("cycle_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("participation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("assigned_minor", sa.BigInteger(), nullable=False),
        sa.Column("state", sa.String(16), server_default="enrolled", nullable=False),
        sa.Column("version", sa.Integer(), server_default="1", nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.ForeignKeyConstraint(
            ["cycle_id"], ["uvse_finance_contribution_cycle.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["participation_id"],
            ["uvse_finance_contribution_participation.id"],
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint("cycle_id", "participation_id", name="uq_cycle_participation_member"),
        sa.CheckConstraint("assigned_minor > 0", name="assigned"),
        sa.CheckConstraint("state IN ('enrolled','opted_out')", name="state"),
        sa.CheckConstraint("version > 0", name="version"),
    )
    op.create_index(
        "ix_contribution_cycle_participation_state",
        "uvse_finance_contribution_cycle_participation",
        ["cycle_id", "state"],
    )
    op.execute(
        sa.text(
            """
            INSERT INTO uvse_finance_contribution_cycle_participation
                (id, cycle_id, participation_id, assigned_minor, state, version)
            SELECT gen_random_uuid(), cycle.id, participation.id,
                   participation.assigned_minor, 'enrolled', 1
            FROM uvse_finance_contribution_cycle AS cycle
            JOIN uvse_finance_contribution_participation AS participation
              ON participation.program_id = cycle.program_id
            WHERE participation.target_type = 'member'
              AND participation.state = 'approved'
              AND participation.assigned_minor IS NOT NULL
            ON CONFLICT (cycle_id, participation_id) DO NOTHING
            """
        )
    )
    op.create_check_constraint(
        "ck_uvse_finance_contribution_program_recurrence",
        "uvse_finance_contribution_program",
        "recurrence IS NULL OR recurrence IN ('weekly','monthly')",
    )
    op.drop_constraint(
        "ck_uvse_finance_contribution_cycle_state",
        "uvse_finance_contribution_cycle",
        type_="check",
    )
    op.create_check_constraint(
        "ck_uvse_finance_contribution_cycle_state",
        "uvse_finance_contribution_cycle",
        "state IN ('enrolling','scheduled','active','extension_requested','release_pending','completed','refund_pending','cancelled','expired')",
    )
    op.execute(
        sa.text(
            """
            DO $$
            DECLARE current_definition text;
            DECLARE original_expression text;
            BEGIN
                SELECT pg_get_constraintdef(oid) INTO current_definition
                FROM pg_constraint
                WHERE conname = 'ck_uvse_notification_inbox_notice_kind'
                  AND conrelid = 'uvse_notification_inbox'::regclass;
                IF current_definition IS NULL THEN
                    RAISE EXCEPTION 'notification notice-kind constraint is missing';
                END IF;
                original_expression := substring(
                    current_definition FROM 8 FOR char_length(current_definition) - 8
                );
                ALTER TABLE uvse_notification_inbox
                    DROP CONSTRAINT ck_uvse_notification_inbox_notice_kind;
                EXECUTE format(
                    'ALTER TABLE uvse_notification_inbox ADD CONSTRAINT '
                    'ck_uvse_notification_inbox_notice_kind CHECK ((%s) OR notice_kind IN (%L,%L,%L,%L,%L,%L,%L))',
                    original_expression,
                    'finance.contribution.cycle_prepared',
                    'finance.contribution.cycle_scheduled',
                    'finance.contribution.cycle_started',
                    'finance.contribution.cycle_cancelled',
                    'finance.contribution.cycle_expired',
                    'finance.contribution.cycle_opt_out_confirmed',
                    'finance.contribution.cycle_participant_opted_out'
                );
            END $$
            """
        )
    )


def downgrade() -> None:
    op.execute(
        sa.text(
            """
            DO $$
            DECLARE current_definition text;
            DECLARE extended_expression text;
            DECLARE original_expression text;
            BEGIN
                IF EXISTS (SELECT 1 FROM uvse_finance_contribution_cycle_participation)
                   OR EXISTS (
                       SELECT 1 FROM uvse_finance_contribution_cycle WHERE state = 'scheduled'
                   )
                   OR EXISTS (
                       SELECT 1 FROM uvse_notification_inbox
                       WHERE notice_kind LIKE 'finance.contribution.cycle_%'
                   ) THEN
                    RAISE EXCEPTION 'recurring contribution evidence must be retained before downgrade'
                    USING ERRCODE = '23514';
                END IF;
                SELECT pg_get_constraintdef(oid) INTO current_definition
                FROM pg_constraint
                WHERE conname = 'ck_uvse_notification_inbox_notice_kind'
                  AND conrelid = 'uvse_notification_inbox'::regclass;
                extended_expression := substring(
                    current_definition FROM 8 FOR char_length(current_definition) - 8
                );
                original_expression := split_part(
                    extended_expression,
                    ' OR notice_kind IN ',
                    1
                );
                IF left(original_expression, 1) = '(' AND right(original_expression, 1) = ')' THEN
                    original_expression := substring(
                        original_expression FROM 2 FOR char_length(original_expression) - 2
                    );
                END IF;
                ALTER TABLE uvse_notification_inbox
                    DROP CONSTRAINT ck_uvse_notification_inbox_notice_kind;
                EXECUTE format(
                    'ALTER TABLE uvse_notification_inbox ADD CONSTRAINT '
                    'ck_uvse_notification_inbox_notice_kind CHECK (%s)',
                    original_expression
                );
            END $$
            """
        )
    )
    op.drop_constraint(
        "ck_uvse_finance_contribution_cycle_state",
        "uvse_finance_contribution_cycle",
        type_="check",
    )
    op.create_check_constraint(
        "ck_uvse_finance_contribution_cycle_state",
        "uvse_finance_contribution_cycle",
        "state IN ('enrolling','active','extension_requested','release_pending','completed','refund_pending','cancelled','expired')",
    )
    op.drop_constraint(
        "ck_uvse_finance_contribution_program_recurrence",
        "uvse_finance_contribution_program",
        type_="check",
    )
    op.drop_table("uvse_finance_contribution_cycle_participation")
