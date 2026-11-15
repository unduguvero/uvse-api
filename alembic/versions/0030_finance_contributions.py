"""Add scoped contribution obligations and transfer-backed installments.

Revision ID: 0030_finance_contributions
Revises: 0029_finance_stk_deposits
"""

import sqlalchemy as sa

from alembic import op

revision = "0030_finance_contributions"
down_revision = "0029_finance_stk_deposits"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "uvse_finance_contribution_obligation",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("organization_kind", sa.String(length=16), nullable=False),
        sa.Column("created_by", sa.Uuid(), nullable=False),
        sa.Column("title", sa.String(length=120), nullable=False),
        sa.Column("description", sa.String(length=500), nullable=True),
        sa.Column("currency", sa.String(length=3), server_default="KES", nullable=False),
        sa.Column("target_minor", sa.BigInteger(), nullable=False),
        sa.Column("due_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("state", sa.String(length=16), server_default="open", nullable=False),
        sa.Column("version", sa.Integer(), server_default="1", nullable=False),
        sa.Column("created_audit_id", sa.Uuid(), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.CheckConstraint("organization_kind IN ('cbo','group')", name="organization_kind"),
        sa.CheckConstraint("currency = 'KES'", name="currency"),
        sa.CheckConstraint("target_minor > 0", name="target"),
        sa.CheckConstraint("state IN ('open','closed','cancelled')", name="state"),
        sa.CheckConstraint("version > 0", name="version"),
        sa.ForeignKeyConstraint(
            ["organization_id", "organization_kind"],
            ["uvse_organization.id", "uvse_organization.kind"],
            ondelete="RESTRICT",
            name="fk_contribution_obligation_organization",
        ),
        sa.ForeignKeyConstraint(
            ["created_by"],
            ["uvse_identity.id"],
            ondelete="RESTRICT",
            name="fk_contribution_creator",
        ),
        sa.ForeignKeyConstraint(
            ["created_audit_id"],
            ["uvse_audit_record.id"],
            ondelete="RESTRICT",
            name="fk_contribution_obligation_audit",
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_contribution_obligation_org_state_due",
        "uvse_finance_contribution_obligation",
        ["organization_id", "state", "due_at"],
    )
    op.create_table(
        "uvse_finance_contribution_payment",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("obligation_id", sa.Uuid(), nullable=False),
        sa.Column("request_id", sa.Uuid(), nullable=False),
        sa.Column("payer_id", sa.Uuid(), nullable=False),
        sa.Column("amount_minor", sa.BigInteger(), nullable=False),
        sa.Column("currency", sa.String(length=3), server_default="KES", nullable=False),
        sa.Column("journal_batch_id", sa.Uuid(), nullable=False),
        sa.Column("audit_record_id", sa.Uuid(), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.CheckConstraint("currency = 'KES'", name="currency"),
        sa.CheckConstraint("amount_minor > 0", name="amount"),
        sa.ForeignKeyConstraint(
            ["obligation_id"],
            ["uvse_finance_contribution_obligation.id"],
            ondelete="RESTRICT",
            name="fk_contribution_payment_obligation",
        ),
        sa.ForeignKeyConstraint(
            ["request_id"],
            ["uvse_finance_request.id"],
            ondelete="RESTRICT",
            name="fk_contribution_payment_request",
        ),
        sa.ForeignKeyConstraint(
            ["payer_id"], ["uvse_identity.id"], ondelete="RESTRICT", name="fk_contribution_payer"
        ),
        sa.ForeignKeyConstraint(
            ["journal_batch_id"],
            ["uvse_finance_journal_batch.id"],
            ondelete="RESTRICT",
            name="fk_contribution_payment_journal",
        ),
        sa.ForeignKeyConstraint(
            ["audit_record_id"],
            ["uvse_audit_record.id"],
            ondelete="RESTRICT",
            name="fk_contribution_payment_audit",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("request_id", name="uq_contribution_payment_request"),
    )
    op.create_index(
        "ix_contribution_payment_obligation_created",
        "uvse_finance_contribution_payment",
        ["obligation_id", "created_at"],
    )


def downgrade() -> None:
    op.execute(
        "DO $$ BEGIN IF EXISTS (SELECT 1 FROM uvse_finance_contribution_payment) OR "
        "EXISTS (SELECT 1 FROM uvse_finance_contribution_obligation) THEN "
        "RAISE EXCEPTION 'contribution history must be retained before downgrade' "
        "USING ERRCODE = '23514'; END IF; END $$"
    )
    op.drop_index(
        "ix_contribution_payment_obligation_created", table_name="uvse_finance_contribution_payment"
    )
    op.drop_table("uvse_finance_contribution_payment")
    op.drop_index(
        "ix_contribution_obligation_org_state_due",
        table_name="uvse_finance_contribution_obligation",
    )
    op.drop_table("uvse_finance_contribution_obligation")
