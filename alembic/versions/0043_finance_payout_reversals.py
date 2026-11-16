"""Add isolated, auditable Daraja B2C payout reversals.

Revision ID: 0043_finance_payout_reversals
Revises: 0042_contribution_org_invites
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0043_finance_payout_reversals"
down_revision: str | None = "0042_contribution_org_invites"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "uvse_finance_payout_reversal_intent",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("request_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("payout_intent_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("member_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("source_wallet_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("provider_key", sa.String(32), nullable=False),
        sa.Column("currency", sa.String(3), server_default="KES", nullable=False),
        sa.Column("amount_minor", sa.BigInteger(), nullable=False),
        sa.Column("platform_fee_minor", sa.BigInteger(), server_default="0", nullable=False),
        sa.Column("total_debit_minor", sa.BigInteger(), nullable=False),
        sa.Column("callback_token_ciphertext", sa.String(2048), nullable=False),
        sa.Column("callback_token_digest", sa.String(64), nullable=False),
        sa.Column("state", sa.String(32), server_default="ready", nullable=False),
        sa.Column("dispatch_attempts", sa.Integer(), server_default="0", nullable=False),
        sa.Column("originator_conversation_id", sa.String(80)),
        sa.Column("conversation_id", sa.String(80)),
        sa.Column("provider_receipt_id", sa.String(40)),
        sa.Column("failure_code", sa.String(40)),
        sa.Column("created_audit_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("settled_audit_id", postgresql.UUID(as_uuid=True)),
        sa.Column("journal_batch_id", postgresql.UUID(as_uuid=True)),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.Column("dispatch_started_at", sa.DateTime(timezone=True)),
        sa.Column("settled_at", sa.DateTime(timezone=True)),
        sa.Column("revision", sa.Integer(), server_default="1", nullable=False),
        sa.ForeignKeyConstraint(["request_id"], ["uvse_finance_request.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(
            ["payout_intent_id"], ["uvse_finance_payout_intent.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(["member_id"], ["uvse_identity.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(
            ["source_wallet_id"], ["uvse_finance_wallet.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["created_audit_id"], ["uvse_audit_record.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["settled_audit_id"], ["uvse_audit_record.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["journal_batch_id"], ["uvse_finance_journal_batch.id"], ondelete="RESTRICT"
        ),
        sa.CheckConstraint("provider_key = 'mpesa_daraja_b2c'", name="provider"),
        sa.CheckConstraint(
            "currency = 'KES' AND amount_minor > 0 AND platform_fee_minor >= 0 "
            "AND total_debit_minor = amount_minor + platform_fee_minor",
            name="amounts",
        ),
        sa.CheckConstraint(
            "state IN ('ready','dispatching','processing','needs_reconciliation','settled','failed')",
            name="state",
        ),
        sa.CheckConstraint("dispatch_attempts BETWEEN 0 AND 1", name="dispatch_attempts"),
        sa.CheckConstraint(
            "(state = 'ready' AND dispatch_attempts = 0 AND dispatch_started_at IS NULL) OR "
            "(state IN ('dispatching','processing','needs_reconciliation','settled','failed') "
            "AND dispatch_attempts = 1 AND dispatch_started_at IS NOT NULL)",
            name="dispatch_state",
        ),
        sa.CheckConstraint(
            "(state = 'settled' AND settled_at IS NOT NULL AND settled_audit_id IS NOT NULL "
            "AND journal_batch_id IS NOT NULL) OR "
            "(state <> 'settled' AND settled_at IS NULL AND journal_batch_id IS NULL)",
            name="settlement",
        ),
        sa.CheckConstraint("length(callback_token_digest) = 64", name="callback_token_digest"),
        sa.UniqueConstraint("request_id", name="uq_finance_payout_reversal_request"),
        sa.UniqueConstraint("payout_intent_id", name="uq_finance_payout_reversal_payout"),
        sa.UniqueConstraint(
            "provider_key", "provider_receipt_id", name="uq_finance_payout_reversal_receipt"
        ),
        sa.UniqueConstraint("callback_token_digest", name="uq_finance_payout_reversal_callback"),
    )
    op.create_index(
        "ix_finance_payout_reversal_state",
        "uvse_finance_payout_reversal_intent",
        ["state", "created_at"],
    )

    op.create_table(
        "uvse_finance_payout_reversal_event",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("reversal_intent_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("provider_key", sa.String(32), nullable=False),
        sa.Column("event_digest", sa.String(64), nullable=False),
        sa.Column("body_digest", sa.String(64), nullable=False),
        sa.Column("event_kind", sa.String(16), nullable=False),
        sa.Column("outcome_code", sa.String(40), nullable=False),
        sa.Column("provider_receipt_id", sa.String(40)),
        sa.Column("audit_record_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column(
            "received_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.ForeignKeyConstraint(
            ["reversal_intent_id"], ["uvse_finance_payout_reversal_intent.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(["audit_record_id"], ["uvse_audit_record.id"], ondelete="RESTRICT"),
        sa.CheckConstraint("provider_key = 'mpesa_daraja_b2c'", name="provider"),
        sa.CheckConstraint("event_kind IN ('result','timeout')", name="event_kind"),
        sa.CheckConstraint("length(event_digest) = 64", name="event_digest"),
        sa.CheckConstraint("length(body_digest) = 64", name="body_digest"),
        sa.UniqueConstraint("event_digest", name="uq_finance_payout_reversal_event_digest"),
    )
    op.create_index(
        "ix_finance_payout_reversal_event_intent",
        "uvse_finance_payout_reversal_event",
        ["reversal_intent_id", "received_at"],
    )


def downgrade() -> None:
    bind = op.get_bind()
    has_history = bind.scalar(
        sa.text(
            "SELECT EXISTS (SELECT 1 FROM uvse_finance_payout_reversal_event) "
            "OR EXISTS (SELECT 1 FROM uvse_finance_payout_reversal_intent)"
        )
    )
    if has_history:
        raise RuntimeError("Daraja payout reversal history cannot be safely downgraded")
    op.drop_index(
        "ix_finance_payout_reversal_event_intent",
        table_name="uvse_finance_payout_reversal_event",
    )
    op.drop_table("uvse_finance_payout_reversal_event")
    op.drop_index(
        "ix_finance_payout_reversal_state",
        table_name="uvse_finance_payout_reversal_intent",
    )
    op.drop_table("uvse_finance_payout_reversal_intent")
