"""Add Resend delivery history and idempotent signed webhook events.

Revision ID: 0022_resend_delivery_events
Revises: 0021_event_notifications
"""

import sqlalchemy as sa

from alembic import op

revision = "0022_resend_delivery_events"
down_revision = "0021_event_notifications"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.drop_constraint(
        op.f("ck_uvse_email_delivery_template"), "uvse_email_delivery", type_="check"
    )
    op.drop_constraint(op.f("ck_uvse_email_delivery_state"), "uvse_email_delivery", type_="check")
    op.create_check_constraint(
        op.f("ck_uvse_email_delivery_template"),
        "uvse_email_delivery",
        "template IN ('invitation','verify_email','security_notice','factor_recovery',"
        "'factor_recovery_reset','notification')",
    )
    op.create_check_constraint(
        op.f("ck_uvse_email_delivery_state"),
        "uvse_email_delivery",
        "state IN ('queued','provider_accepted','local_delivered','delivery_delayed',"
        "'delivered','bounced','complained','suppressed','provider_failed','dead_letter','cancelled')",
    )
    op.add_column("uvse_email_delivery", sa.Column("dedupe_key", sa.String(64), nullable=True))
    op.create_unique_constraint(
        op.f("uq_uvse_email_delivery_dedupe_key"), "uvse_email_delivery", ["dedupe_key"]
    )
    op.create_table(
        "uvse_resend_webhook_event",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("provider_event_id", sa.String(128), nullable=False),
        sa.Column("event_digest", sa.String(64), nullable=False),
        sa.Column("event_type", sa.String(48), nullable=False),
        sa.Column("provider_message_id", sa.String(160), nullable=True),
        sa.Column("email_delivery_id", sa.Uuid(), nullable=True),
        sa.Column("audit_record_id", sa.Uuid(), nullable=False),
        sa.Column(
            "received_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.ForeignKeyConstraint(
            ["email_delivery_id"],
            ["uvse_email_delivery.id"],
            ondelete="RESTRICT",
            name="fk_resend_event_delivery",
        ),
        sa.ForeignKeyConstraint(
            ["audit_record_id"],
            ["uvse_audit_record.id"],
            name="fk_resend_event_audit",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_uvse_resend_webhook_event"),
        sa.UniqueConstraint(
            "provider_event_id", name=op.f("uq_uvse_resend_webhook_event_provider_id")
        ),
        sa.CheckConstraint(
            "event_type IN ('email.sent','email.delivered','email.delivery_delayed',"
            "'email.bounced','email.complained','email.suppressed','email.failed')",
            name=op.f("ck_uvse_resend_webhook_event_event_type"),
        ),
    )
    op.create_index(
        "ix_uvse_resend_webhook_event_delivery",
        "uvse_resend_webhook_event",
        ["email_delivery_id", "received_at"],
    )


def downgrade() -> None:
    connection = op.get_bind()
    webhook_data = connection.scalar(
        sa.text("SELECT EXISTS (SELECT 1 FROM uvse_resend_webhook_event)")
    )
    extended_delivery_data = connection.scalar(
        sa.text(
            "SELECT EXISTS (SELECT 1 FROM uvse_email_delivery "
            "WHERE template = 'notification' OR state IN "
            "('delivery_delayed','delivered','bounced','complained','suppressed','provider_failed') "
            "OR dedupe_key IS NOT NULL)"
        )
    )
    if webhook_data or extended_delivery_data:
        raise RuntimeError("Resend delivery evidence prevents downgrade")
    op.drop_index("ix_uvse_resend_webhook_event_delivery", table_name="uvse_resend_webhook_event")
    op.drop_table("uvse_resend_webhook_event")
    op.drop_constraint(
        op.f("uq_uvse_email_delivery_dedupe_key"), "uvse_email_delivery", type_="unique"
    )
    op.drop_column("uvse_email_delivery", "dedupe_key")
    op.drop_constraint(op.f("ck_uvse_email_delivery_state"), "uvse_email_delivery", type_="check")
    op.drop_constraint(
        op.f("ck_uvse_email_delivery_template"), "uvse_email_delivery", type_="check"
    )
    op.create_check_constraint(
        op.f("ck_uvse_email_delivery_template"),
        "uvse_email_delivery",
        "template IN ('invitation','verify_email','security_notice','factor_recovery','factor_recovery_reset')",
    )
    op.create_check_constraint(
        op.f("ck_uvse_email_delivery_state"),
        "uvse_email_delivery",
        "state IN ('queued','provider_accepted','local_delivered','dead_letter','cancelled')",
    )
