"""Extend the recipient-owned inbox for safe domain notifications.

Revision ID: 0021_event_notifications
Revises: 0020_executive_appointments
"""

import sqlalchemy as sa

from alembic import op

revision = "0021_event_notifications"
down_revision = "0020_executive_appointments"
branch_labels = None
depends_on = None


_OLD_NOTICE_KINDS = (
    "'sessions.refresh_reused','sessions.logged_out_all','sessions.signed_in',"
    "'sessions.recovered','mfa.verified','mfa.recovery_generated',"
    "'mfa.recovery_consumed','wallet_pin.created','wallet_pin.changed',"
    "'wallet_pin.reset','onboarding.completed'"
)

_NOTICE_KINDS = (
    f"{_OLD_NOTICE_KINDS},'finance.transfer.approval_requested',"
    "'finance.transfer.request_submitted','finance.transfer.approved',"
    "'finance.transfer.rejected','finance.transfer.posted',"
    "'finance.withdrawal.processing','finance.withdrawal.completed',"
    "'finance.withdrawal.failed','finance.withdrawal.reconciliation',"
    "'finance.policy.changed','finance.wallet.frozen'"
)


def upgrade() -> None:
    op.drop_constraint(
        "uq_uvse_notification_inbox_audit_record",
        "uvse_notification_inbox",
        type_="unique",
    )
    op.drop_constraint(
        "ck_uvse_notification_inbox_notice_kind", "uvse_notification_inbox", type_="check"
    )
    op.add_column("uvse_notification_inbox", sa.Column("category", sa.String(24), nullable=True))
    op.add_column("uvse_notification_inbox", sa.Column("title", sa.String(120), nullable=True))
    op.add_column("uvse_notification_inbox", sa.Column("message", sa.Text(), nullable=True))
    op.add_column("uvse_notification_inbox", sa.Column("severity", sa.String(24), nullable=True))
    op.add_column(
        "uvse_notification_inbox", sa.Column("resource_type", sa.String(80), nullable=True)
    )
    op.add_column("uvse_notification_inbox", sa.Column("resource_id", sa.Uuid(), nullable=True))
    op.add_column("uvse_notification_inbox", sa.Column("organization_id", sa.Uuid(), nullable=True))
    op.add_column("uvse_notification_inbox", sa.Column("dedupe_key", sa.String(64), nullable=True))
    op.add_column(
        "uvse_notification_inbox",
        sa.Column("archived_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.execute(
        sa.text(
            "UPDATE uvse_notification_inbox SET "
            "category = CASE WHEN notice_kind = 'onboarding.completed' THEN 'system' ELSE 'security' END, "
            "title = CASE WHEN notice_kind = 'onboarding.completed' THEN 'Setup complete' ELSE 'Account security update' END, "
            "message = CASE notice_kind "
            "WHEN 'sessions.refresh_reused' THEN 'A reused session credential was detected. That session was signed out.' "
            "WHEN 'sessions.logged_out_all' THEN 'Your account was signed out on all devices in Client and Admin.' "
            "WHEN 'sessions.signed_in' THEN 'A new session signed into your account.' "
            "WHEN 'sessions.recovered' THEN 'Your initial account session was replaced after completion recovery.' "
            "WHEN 'mfa.verified' THEN 'Your authenticator was enabled.' "
            "WHEN 'mfa.recovery_generated' THEN 'New recovery codes were generated. Previous codes are invalid.' "
            "WHEN 'mfa.recovery_consumed' THEN 'A recovery code was used to verify your account.' "
            "WHEN 'wallet_pin.created' THEN 'Your Wallet PIN was configured.' "
            "WHEN 'wallet_pin.changed' THEN 'Your Wallet PIN was changed.' "
            "WHEN 'wallet_pin.reset' THEN 'Your Wallet PIN was reset.' "
            "ELSE 'Your account setup is complete.' END, "
            "severity = CASE WHEN notice_kind IN ('sessions.refresh_reused','sessions.logged_out_all','sessions.signed_in','sessions.recovered','mfa.recovery_generated','mfa.recovery_consumed','wallet_pin.reset') THEN 'security' ELSE 'info' END, "
            "resource_type = 'identity', resource_id = recipient_id, "
            "dedupe_key = 'legacy:' || id::text"
        )
    )
    op.alter_column("uvse_notification_inbox", "category", nullable=False)
    op.alter_column("uvse_notification_inbox", "title", nullable=False)
    op.alter_column("uvse_notification_inbox", "message", nullable=False)
    op.alter_column("uvse_notification_inbox", "severity", nullable=False)
    op.alter_column("uvse_notification_inbox", "dedupe_key", nullable=False)
    op.create_foreign_key(
        "fk_uvse_notification_inbox_organization",
        "uvse_notification_inbox",
        "uvse_organization",
        ["organization_id"],
        ["id"],
        ondelete="RESTRICT",
    )
    op.create_unique_constraint(
        "uq_uvse_notification_inbox_recipient_dedupe",
        "uvse_notification_inbox",
        ["recipient_id", "audience", "dedupe_key"],
    )
    op.create_check_constraint(
        "ck_uvse_notification_inbox_notice_kind",
        "uvse_notification_inbox",
        f"notice_kind IN ({_NOTICE_KINDS})",
    )
    op.create_check_constraint(
        "ck_uvse_notification_inbox_category",
        "uvse_notification_inbox",
        "category IN ('security','finance','organization','system')",
    )
    op.create_check_constraint(
        "ck_uvse_notification_inbox_severity",
        "uvse_notification_inbox",
        "severity IN ('info','action_required','security')",
    )
    op.create_check_constraint(
        "ck_uvse_notification_inbox_archive_time",
        "uvse_notification_inbox",
        "archived_at IS NULL OR archived_at >= created_at",
    )


def downgrade() -> None:
    connection = op.get_bind()
    incompatible = connection.scalar(
        sa.text(
            "SELECT EXISTS ("
            "SELECT 1 FROM uvse_notification_inbox WHERE category NOT IN ('security','system') "
            "OR archived_at IS NOT NULL) OR EXISTS ("
            "SELECT audit_record_id FROM uvse_notification_inbox "
            "GROUP BY audit_record_id HAVING count(*) > 1)"
        )
    )
    if incompatible:
        raise RuntimeError("domain notification data prevents downgrade")
    op.drop_constraint(
        "ck_uvse_notification_inbox_archive_time", "uvse_notification_inbox", type_="check"
    )
    op.drop_constraint(
        "ck_uvse_notification_inbox_severity", "uvse_notification_inbox", type_="check"
    )
    op.drop_constraint(
        "ck_uvse_notification_inbox_category", "uvse_notification_inbox", type_="check"
    )
    op.drop_constraint(
        "ck_uvse_notification_inbox_notice_kind", "uvse_notification_inbox", type_="check"
    )
    op.drop_constraint(
        "uq_uvse_notification_inbox_recipient_dedupe",
        "uvse_notification_inbox",
        type_="unique",
    )
    op.drop_constraint(
        "fk_uvse_notification_inbox_organization",
        "uvse_notification_inbox",
        type_="foreignkey",
    )
    for name in (
        "category",
        "title",
        "message",
        "severity",
        "resource_type",
        "resource_id",
        "organization_id",
        "dedupe_key",
        "archived_at",
    ):
        op.drop_column("uvse_notification_inbox", name)
    op.create_unique_constraint(
        "uq_uvse_notification_inbox_audit_record",
        "uvse_notification_inbox",
        ["audit_record_id"],
    )
    op.create_check_constraint(
        "ck_uvse_notification_inbox_notice_kind",
        "uvse_notification_inbox",
        f"notice_kind IN ({_OLD_NOTICE_KINDS})",
    )
