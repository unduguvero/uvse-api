"""Recipient-owned in-app security notification inbox.

Revision ID: 0014_notification_inbox
Revises: 0013_refresh_families
"""

import sqlalchemy as sa

from alembic import op

revision = "0014_notification_inbox"
down_revision = "0013_refresh_families"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "uvse_notification_inbox",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("recipient_id", sa.Uuid(), nullable=False),
        sa.Column("audit_record_id", sa.Uuid(), nullable=False),
        sa.Column("audience", sa.String(16), nullable=False),
        sa.Column("notice_kind", sa.String(64), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.Column("read_at", sa.DateTime(timezone=True)),
        sa.ForeignKeyConstraint(["recipient_id"], ["uvse_identity.id"]),
        sa.ForeignKeyConstraint(["audit_record_id"], ["uvse_audit_record.id"]),
        sa.UniqueConstraint("audit_record_id", name="uq_uvse_notification_inbox_audit_record"),
        sa.CheckConstraint(
            "audience IN ('client','admin')", name="ck_uvse_notification_inbox_audience"
        ),
        sa.CheckConstraint(
            "notice_kind IN ("
            "'sessions.refresh_reused','sessions.logged_out_all','sessions.signed_in',"
            "'sessions.recovered','mfa.verified','mfa.recovery_generated',"
            "'mfa.recovery_consumed','wallet_pin.created','wallet_pin.changed',"
            "'wallet_pin.reset','onboarding.completed')",
            name="ck_uvse_notification_inbox_notice_kind",
        ),
        sa.CheckConstraint(
            "read_at IS NULL OR read_at >= created_at",
            name="ck_uvse_notification_inbox_read_time",
        ),
    )
    op.create_index(
        "ix_uvse_notification_inbox_owner_audience_created",
        "uvse_notification_inbox",
        ["recipient_id", "audience", "created_at", "id"],
    )
    op.create_index(
        "ix_uvse_notification_inbox_unread",
        "uvse_notification_inbox",
        ["recipient_id", "audience", "created_at", "id"],
        postgresql_where=sa.text("read_at IS NULL"),
    )


def downgrade() -> None:
    connection = op.get_bind()
    has_inbox_data = connection.scalar(
        sa.text("SELECT EXISTS (SELECT 1 FROM uvse_notification_inbox)")
    )
    if has_inbox_data:
        raise RuntimeError("notification inbox data prevents downgrade")
    op.drop_index("ix_uvse_notification_inbox_unread", table_name="uvse_notification_inbox")
    op.drop_index(
        "ix_uvse_notification_inbox_owner_audience_created",
        table_name="uvse_notification_inbox",
    )
    op.drop_table("uvse_notification_inbox")
