"""Persist normalized STK callbacks received before provider acceptance.

Revision ID: 0060_stk_callback_race_recovery
Revises: 0059_mgr_unavailable_wallet_hold
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0060_stk_callback_race_recovery"
down_revision: str | None = "0059_mgr_unavailable_wallet_hold"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "uvse_finance_deposit_callback_receipt",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("deposit_intent_id", sa.Uuid(), nullable=False),
        sa.Column("provider_key", sa.String(length=32), nullable=False),
        sa.Column("event_digest", sa.String(length=64), nullable=False),
        sa.Column("body_digest", sa.String(length=64), nullable=False),
        sa.Column("merchant_request_id", sa.String(length=80), nullable=True),
        sa.Column("checkout_request_id", sa.String(length=80), nullable=True),
        sa.Column("result_code", sa.Integer(), nullable=True),
        sa.Column("amount_minor", sa.BigInteger(), nullable=True),
        sa.Column("receipt_id", sa.String(length=40), nullable=True),
        sa.Column("audit_record_id", sa.Uuid(), nullable=False),
        sa.Column(
            "received_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.CheckConstraint("provider_key = 'mpesa_daraja_stk'", name="provider"),
        sa.CheckConstraint("length(event_digest) = 64", name="event_digest"),
        sa.CheckConstraint("length(body_digest) = 64", name="body_digest"),
        sa.CheckConstraint("result_code IS NULL OR result_code >= 0", name="result_code"),
        sa.CheckConstraint("amount_minor IS NULL OR amount_minor >= 0", name="amount"),
        sa.ForeignKeyConstraint(
            ["deposit_intent_id"],
            ["uvse_finance_deposit_intent.id"],
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(["audit_record_id"], ["uvse_audit_record.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "provider_key", "event_digest", name="uq_finance_deposit_callback_digest"
        ),
    )
    op.create_index(
        "ix_finance_deposit_callback_received",
        "uvse_finance_deposit_callback_receipt",
        ["deposit_intent_id", "received_at"],
    )
    op.execute(
        "CREATE TRIGGER uvse_finance_deposit_callback_receipt_append_only "
        "BEFORE UPDATE OR DELETE ON uvse_finance_deposit_callback_receipt "
        "FOR EACH ROW EXECUTE FUNCTION uvse_reject_finance_decision_mutation()"
    )
    op.execute(
        "CREATE TRIGGER uvse_finance_deposit_callback_receipt_no_truncate "
        "BEFORE TRUNCATE ON uvse_finance_deposit_callback_receipt "
        "FOR EACH STATEMENT EXECUTE FUNCTION uvse_reject_finance_decision_mutation()"
    )


def downgrade() -> None:
    op.execute(
        """
        DO $$ BEGIN
          IF EXISTS (SELECT 1 FROM uvse_finance_deposit_callback_receipt) THEN
            RAISE EXCEPTION 'STK callback receipts must be retained before downgrade'
              USING ERRCODE = '23514';
          END IF;
        END $$
        """
    )
    op.execute(
        "DROP TRIGGER uvse_finance_deposit_callback_receipt_no_truncate "
        "ON uvse_finance_deposit_callback_receipt"
    )
    op.execute(
        "DROP TRIGGER uvse_finance_deposit_callback_receipt_append_only "
        "ON uvse_finance_deposit_callback_receipt"
    )
    op.drop_index(
        "ix_finance_deposit_callback_received",
        table_name="uvse_finance_deposit_callback_receipt",
    )
    op.drop_table("uvse_finance_deposit_callback_receipt")
