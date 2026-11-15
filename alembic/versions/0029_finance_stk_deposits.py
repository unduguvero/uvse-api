"""Add audited member STK deposits and provider event ownership.

Revision ID: 0029_finance_stk_deposits
Revises: 0028_finance_status_queries
"""

import sqlalchemy as sa

from alembic import op

revision = "0029_finance_stk_deposits"
down_revision = "0028_finance_status_queries"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "uvse_finance_deposit_intent",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("provider_key", sa.String(length=32), nullable=False),
        sa.Column("member_id", sa.Uuid(), nullable=False),
        sa.Column("wallet_id", sa.Uuid(), nullable=False),
        sa.Column("currency", sa.String(length=3), server_default="KES", nullable=False),
        sa.Column("amount_minor", sa.BigInteger(), nullable=False),
        sa.Column("payer_ciphertext", sa.String(length=2048), nullable=False),
        sa.Column("payer_digest", sa.String(length=64), nullable=False),
        sa.Column("callback_token_ciphertext", sa.String(length=2048), nullable=False),
        sa.Column("callback_token_digest", sa.String(length=64), nullable=False),
        sa.Column("state", sa.String(length=32), server_default="ready", nullable=False),
        sa.Column("dispatch_attempts", sa.Integer(), server_default="0", nullable=False),
        sa.Column("merchant_request_id", sa.String(length=80), nullable=True),
        sa.Column("checkout_request_id", sa.String(length=80), nullable=True),
        sa.Column("provider_receipt_id", sa.String(length=40), nullable=True),
        sa.Column("failure_code", sa.String(length=40), nullable=True),
        sa.Column("created_audit_id", sa.Uuid(), nullable=False),
        sa.Column("settled_audit_id", sa.Uuid(), nullable=True),
        sa.Column("journal_batch_id", sa.Uuid(), nullable=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.Column("dispatch_started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("settled_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revision", sa.Integer(), server_default="1", nullable=False),
        sa.CheckConstraint("provider_key = 'mpesa_daraja_stk'", name="provider"),
        sa.CheckConstraint("currency = 'KES'", name="currency"),
        sa.CheckConstraint("amount_minor >= 100 AND amount_minor % 100 = 0", name="amount"),
        sa.CheckConstraint(
            "state IN ('ready','dispatching','processing','needs_reconciliation','settled','failed')",
            name="state",
        ),
        sa.CheckConstraint("dispatch_attempts BETWEEN 0 AND 1", name="dispatch_attempts"),
        sa.CheckConstraint(
            "(state = 'ready' AND dispatch_attempts = 0 AND dispatch_started_at IS NULL) OR "
            "(state IN ('dispatching','processing','needs_reconciliation','settled','failed') AND dispatch_attempts = 1 AND dispatch_started_at IS NOT NULL)",
            name="dispatch_state",
        ),
        sa.CheckConstraint(
            "(state = 'settled' AND settled_at IS NOT NULL AND settled_audit_id IS NOT NULL AND journal_batch_id IS NOT NULL) OR "
            "(state <> 'settled' AND settled_at IS NULL AND journal_batch_id IS NULL)",
            name="settlement",
        ),
        sa.CheckConstraint("length(payer_digest) = 64", name="payer_digest"),
        sa.CheckConstraint("length(callback_token_digest) = 64", name="callback_token_digest"),
        sa.ForeignKeyConstraint(["member_id"], ["uvse_identity.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["wallet_id"], ["uvse_finance_wallet.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(
            ["created_audit_id"], ["uvse_audit_record.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["settled_audit_id"], ["uvse_audit_record.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["journal_batch_id"], ["uvse_finance_journal_batch.id"], ondelete="RESTRICT"
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "provider_key", "merchant_request_id", name="uq_finance_deposit_merchant"
        ),
        sa.UniqueConstraint(
            "provider_key", "checkout_request_id", name="uq_finance_deposit_checkout"
        ),
        sa.UniqueConstraint(
            "provider_key", "provider_receipt_id", name="uq_finance_deposit_receipt"
        ),
        sa.UniqueConstraint("callback_token_digest", name="uq_finance_deposit_callback_token"),
    )
    op.create_index(
        "ix_finance_deposit_owner_created",
        "uvse_finance_deposit_intent",
        ["member_id", "created_at"],
    )
    op.create_index(
        "ix_finance_deposit_state",
        "uvse_finance_deposit_intent",
        ["state", "created_at"],
    )

    op.alter_column(
        "uvse_finance_provider_event", "payout_intent_id", existing_type=sa.Uuid(), nullable=True
    )
    op.add_column(
        "uvse_finance_provider_event", sa.Column("deposit_intent_id", sa.Uuid(), nullable=True)
    )
    op.drop_constraint(
        op.f("ck_uvse_finance_provider_event_ck_uvse_finance_provider_fe65"),
        "uvse_finance_provider_event",
        type_="check",
    )
    op.create_check_constraint(
        op.f("ck_uvse_finance_provider_event_provider"),
        "uvse_finance_provider_event",
        "provider_key IN ('mpesa_daraja_b2c','mpesa_daraja_stk')",
    )
    op.create_foreign_key(
        op.f("fk_finance_provider_event_deposit_intent"),
        "uvse_finance_provider_event",
        "uvse_finance_deposit_intent",
        ["deposit_intent_id"],
        ["id"],
        ondelete="RESTRICT",
    )
    op.drop_constraint(
        op.f("ck_uvse_finance_provider_event_event_kind"),
        "uvse_finance_provider_event",
        type_="check",
    )
    op.create_check_constraint(
        op.f("ck_uvse_finance_provider_event_event_kind"),
        "uvse_finance_provider_event",
        "event_kind IN ('result','timeout','status_result','status_timeout','deposit_result','deposit_timeout')",
    )
    op.create_check_constraint(
        op.f("ck_uvse_finance_provider_event_intent_reference"),
        "uvse_finance_provider_event",
        "(payout_intent_id IS NOT NULL AND deposit_intent_id IS NULL) OR "
        "(payout_intent_id IS NULL AND deposit_intent_id IS NOT NULL)",
    )
    op.create_index(
        "ix_finance_provider_event_deposit",
        "uvse_finance_provider_event",
        ["deposit_intent_id", "received_at"],
    )
    op.create_index(
        "uq_finance_provider_event_receipt",
        "uvse_finance_provider_event",
        ["provider_key", "provider_receipt_id"],
        unique=True,
        postgresql_where=sa.text("provider_receipt_id IS NOT NULL"),
    )

    op.drop_constraint(
        op.f("ck_uvse_notification_inbox_notice_kind"), "uvse_notification_inbox", type_="check"
    )
    op.create_check_constraint(
        op.f("ck_uvse_notification_inbox_notice_kind"),
        "uvse_notification_inbox",
        "notice_kind IN ("
        "'sessions.refresh_reused','sessions.logged_out_all','sessions.signed_in','sessions.recovered',"
        "'mfa.verified','mfa.recovery_generated','mfa.recovery_consumed','wallet_pin.created','wallet_pin.changed','wallet_pin.reset','onboarding.completed',"
        "'finance.transfer.approval_requested','finance.transfer.request_submitted','finance.transfer.approved','finance.transfer.rejected','finance.transfer.posted','finance.transfer.cancelled','finance.transfer.expired',"
        "'finance.withdrawal.processing','finance.withdrawal.completed','finance.withdrawal.failed','finance.withdrawal.reconciliation','finance.withdrawal.request_submitted','finance.withdrawal.approval_requested','finance.withdrawal.approved','finance.withdrawal.rejected','finance.withdrawal.more_approvals_required','finance.withdrawal.cancelled','finance.withdrawal.expired',"
        "'finance.deposit.requested','finance.deposit.completed','finance.deposit.failed','finance.deposit.reconciliation',"
        "'identity.link.requested','identity.link.accepted','identity.link.unlink_requested','identity.link.unlinked','identity.link.declined','finance.policy.changed','finance.wallet.frozen')",
    )


def downgrade() -> None:
    op.execute(
        "DO $$ BEGIN IF EXISTS (SELECT 1 FROM uvse_finance_deposit_intent) THEN "
        "RAISE EXCEPTION 'finance deposit history must be retained before downgrade' "
        "USING ERRCODE = '23514'; END IF; END $$"
    )
    op.drop_constraint(
        op.f("ck_uvse_notification_inbox_notice_kind"), "uvse_notification_inbox", type_="check"
    )
    op.create_check_constraint(
        op.f("ck_uvse_notification_inbox_notice_kind"),
        "uvse_notification_inbox",
        "notice_kind IN ("
        "'sessions.refresh_reused','sessions.logged_out_all','sessions.signed_in','sessions.recovered',"
        "'mfa.verified','mfa.recovery_generated','mfa.recovery_consumed','wallet_pin.created',"
        "'wallet_pin.changed','wallet_pin.reset','onboarding.completed','finance.transfer.approval_requested',"
        "'finance.transfer.request_submitted','finance.transfer.approved','finance.transfer.rejected',"
        "'finance.transfer.posted','finance.transfer.cancelled','finance.transfer.expired',"
        "'finance.withdrawal.request_submitted','finance.withdrawal.approval_requested',"
        "'finance.withdrawal.approved','finance.withdrawal.more_approvals_required','finance.withdrawal.rejected','finance.withdrawal.cancelled',"
        "'finance.withdrawal.expired','finance.withdrawal.processing','finance.withdrawal.completed',"
        "'finance.withdrawal.failed','finance.withdrawal.reconciliation',"
        "'identity.link.requested','identity.link.accepted','identity.link.unlink_requested',"
        "'identity.link.unlinked','identity.link.declined','finance.policy.changed','finance.wallet.frozen')",
    )
    op.drop_index("uq_finance_provider_event_receipt", table_name="uvse_finance_provider_event")
    op.drop_index("ix_finance_provider_event_deposit", table_name="uvse_finance_provider_event")
    op.drop_constraint(
        op.f("ck_uvse_finance_provider_event_intent_reference"),
        "uvse_finance_provider_event",
        type_="check",
    )
    op.drop_constraint(
        op.f("ck_uvse_finance_provider_event_event_kind"),
        "uvse_finance_provider_event",
        type_="check",
    )
    op.create_check_constraint(
        op.f("ck_uvse_finance_provider_event_event_kind"),
        "uvse_finance_provider_event",
        "event_kind IN ('result','timeout','status_result','status_timeout')",
    )
    op.drop_constraint(
        op.f("fk_finance_provider_event_deposit_intent"),
        "uvse_finance_provider_event",
        type_="foreignkey",
    )
    op.drop_constraint(
        op.f("ck_uvse_finance_provider_event_provider"),
        "uvse_finance_provider_event",
        type_="check",
    )
    op.create_check_constraint(
        op.f("ck_uvse_finance_provider_event_ck_uvse_finance_provider_fe65"),
        "uvse_finance_provider_event",
        "provider_key = 'mpesa_daraja_b2c'",
    )
    op.drop_column("uvse_finance_provider_event", "deposit_intent_id")
    op.alter_column(
        "uvse_finance_provider_event", "payout_intent_id", existing_type=sa.Uuid(), nullable=False
    )
    op.drop_index("ix_finance_deposit_state", table_name="uvse_finance_deposit_intent")
    op.drop_index("ix_finance_deposit_owner_created", table_name="uvse_finance_deposit_intent")
    op.drop_table("uvse_finance_deposit_intent")
