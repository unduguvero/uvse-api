"""Auditable Admin review of contribution cycle deadline extensions.

Revision ID: 0037_contribution_extensions
Revises: 0036_contribution_programs
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0037_contribution_extensions"
down_revision: str | None = "0036_contribution_programs"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_NEW_NOTICE_KINDS = (
    "'finance.contribution.extension_requested','finance.contribution.extension_approved',",
    "'finance.contribution.extension_declined'",
)


def upgrade() -> None:
    op.create_table(
        "uvse_finance_contribution_extension_request",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("cycle_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("requester_identity_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("previous_due_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("requested_due_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("reason", sa.String(500), nullable=False),
        sa.Column("state", sa.String(16), server_default="pending", nullable=False),
        sa.Column("reviewed_by", postgresql.UUID(as_uuid=True)),
        sa.Column("reviewed_at", sa.DateTime(timezone=True)),
        sa.Column("created_audit_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("decision_audit_id", postgresql.UUID(as_uuid=True)),
        sa.Column("version", sa.Integer(), server_default="1", nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.ForeignKeyConstraint(
            ["cycle_id"], ["uvse_finance_contribution_cycle.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["requester_identity_id"], ["uvse_identity.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(["reviewed_by"], ["uvse_identity.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(
            ["created_audit_id"], ["uvse_audit_record.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["decision_audit_id"], ["uvse_audit_record.id"], ondelete="RESTRICT"
        ),
        sa.CheckConstraint("state IN ('pending','approved','declined')", name="state"),
        sa.CheckConstraint("length(trim(reason)) BETWEEN 10 AND 500", name="reason"),
        sa.CheckConstraint("version > 0", name="version"),
    )
    op.create_index(
        "uq_uvse_contribution_extension_pending_cycle",
        "uvse_finance_contribution_extension_request",
        ["cycle_id"],
        unique=True,
        postgresql_where=sa.text("state = 'pending'"),
    )
    op.create_index(
        "ix_uvse_contribution_extension_cycle_created",
        "uvse_finance_contribution_extension_request",
        ["cycle_id", "created_at"],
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
                    'ck_uvse_notification_inbox_notice_kind CHECK ((%s) OR notice_kind IN (%L,%L,%L))',
                    original_expression,
                    'finance.contribution.extension_requested',
                    'finance.contribution.extension_approved',
                    'finance.contribution.extension_declined'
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
                IF EXISTS (SELECT 1 FROM uvse_finance_contribution_extension_request)
                   OR EXISTS (
                       SELECT 1 FROM uvse_notification_inbox
                       WHERE notice_kind LIKE 'finance.contribution.extension_%'
                   ) THEN
                    RAISE EXCEPTION 'contribution extension history must be retained before downgrade'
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
    op.drop_table("uvse_finance_contribution_extension_request")
