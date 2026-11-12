"""Create the FastAPI-owned KES ledger, wallets, holds and reconciliation base.

Revision ID: 0023_finance_ledger_base
Revises: 0022_resend_delivery_events
"""

import sqlalchemy as sa

from alembic import op

revision = "0023_finance_ledger_base"
down_revision = "0022_resend_delivery_events"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "uvse_finance_account",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("code", sa.String(120), nullable=False),
        sa.Column("name", sa.String(160), nullable=False),
        sa.Column("account_type", sa.String(16), nullable=False),
        sa.Column("normal_side", sa.String(8), nullable=False),
        sa.Column("currency", sa.String(3), server_default="KES", nullable=False),
        sa.Column("state", sa.String(16), server_default="active", nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.CheckConstraint(
            "account_type IN ('asset','liability','equity','income','expense')",
            name=op.f("ck_uvse_finance_account_account_type"),
        ),
        sa.CheckConstraint(
            "normal_side IN ('debit','credit')", name=op.f("ck_uvse_finance_account_normal_side")
        ),
        sa.CheckConstraint("currency = 'KES'", name=op.f("ck_uvse_finance_account_currency")),
        sa.CheckConstraint(
            "state IN ('active','closed')", name=op.f("ck_uvse_finance_account_state")
        ),
        sa.CheckConstraint(
            "length(trim(code)) BETWEEN 1 AND 120", name=op.f("ck_uvse_finance_account_code")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_uvse_finance_account")),
        sa.UniqueConstraint("code", name=op.f("uq_uvse_finance_account_code")),
    )
    op.create_table(
        "uvse_finance_journal_batch",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("source_type", sa.String(80), nullable=False),
        sa.Column("source_id", sa.Uuid(), nullable=False),
        sa.Column("fingerprint", sa.String(64), nullable=False),
        sa.Column("audit_record_id", sa.Uuid(), nullable=False),
        sa.Column("state", sa.String(16), server_default="posted", nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.Column(
            "posted_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.ForeignKeyConstraint(
            ["audit_record_id"],
            ["uvse_audit_record.id"],
            ondelete="RESTRICT",
            name=op.f("fk_finance_journal_audit"),
        ),
        sa.CheckConstraint("state = 'posted'", name=op.f("ck_uvse_finance_journal_batch_state")),
        sa.CheckConstraint(
            "length(source_type) BETWEEN 1 AND 80",
            name=op.f("ck_uvse_finance_journal_batch_source_type"),
        ),
        sa.CheckConstraint(
            "length(fingerprint) = 64", name=op.f("ck_uvse_finance_journal_batch_fingerprint")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_uvse_finance_journal_batch")),
        sa.UniqueConstraint(
            "source_type", "source_id", name=op.f("uq_uvse_finance_journal_source")
        ),
    )
    op.create_index(
        "ix_uvse_finance_journal_batch_audit", "uvse_finance_journal_batch", ["audit_record_id"]
    )
    op.create_table(
        "uvse_finance_wallet",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("identity_id", sa.Uuid(), nullable=True),
        sa.Column("organization_id", sa.Uuid(), nullable=True),
        sa.Column("organization_kind", sa.String(16), nullable=True),
        sa.Column("purpose", sa.String(16), nullable=False),
        sa.Column("ledger_account_id", sa.Uuid(), nullable=False),
        sa.Column("currency", sa.String(3), server_default="KES", nullable=False),
        sa.Column("state", sa.String(16), server_default="active", nullable=False),
        sa.Column("version", sa.Integer(), server_default="1", nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.ForeignKeyConstraint(
            ["identity_id"],
            ["uvse_identity.id"],
            ondelete="RESTRICT",
            name=op.f("fk_finance_wallet_identity"),
        ),
        sa.ForeignKeyConstraint(
            ["organization_id", "organization_kind"],
            ["uvse_organization.id", "uvse_organization.kind"],
            ondelete="RESTRICT",
            name=op.f("fk_finance_wallet_organization"),
        ),
        sa.ForeignKeyConstraint(
            ["ledger_account_id"],
            ["uvse_finance_account.id"],
            ondelete="RESTRICT",
            name=op.f("fk_finance_wallet_ledger_account"),
        ),
        sa.CheckConstraint("currency = 'KES'", name=op.f("ck_uvse_finance_wallet_currency")),
        sa.CheckConstraint(
            "purpose IN ('personal','general')", name=op.f("ck_uvse_finance_wallet_purpose")
        ),
        sa.CheckConstraint(
            "state IN ('active','frozen','closed')", name=op.f("ck_uvse_finance_wallet_state")
        ),
        sa.CheckConstraint("version > 0", name=op.f("ck_uvse_finance_wallet_version")),
        sa.CheckConstraint(
            "(identity_id IS NOT NULL AND organization_id IS NULL AND organization_kind IS NULL AND purpose = 'personal') OR (identity_id IS NULL AND organization_id IS NOT NULL AND organization_kind IN ('cbo','group') AND purpose = 'general')",
            name=op.f("ck_uvse_finance_wallet_owner"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_uvse_finance_wallet")),
        sa.UniqueConstraint("ledger_account_id", name=op.f("uq_uvse_finance_wallet_account")),
    )
    op.create_index(
        "uq_finance_wallet_personal_owner",
        "uvse_finance_wallet",
        ["identity_id"],
        unique=True,
        postgresql_where=sa.text("identity_id IS NOT NULL"),
    )
    op.create_index(
        "uq_finance_wallet_organization_owner_purpose",
        "uvse_finance_wallet",
        ["organization_id", "purpose"],
        unique=True,
        postgresql_where=sa.text("organization_id IS NOT NULL"),
    )
    op.create_table(
        "uvse_finance_journal_entry",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("journal_batch_id", sa.Uuid(), nullable=False),
        sa.Column("line_number", sa.Integer(), nullable=False),
        sa.Column("account_id", sa.Uuid(), nullable=False),
        sa.Column("direction", sa.String(8), nullable=False),
        sa.Column("amount_minor", sa.BigInteger(), nullable=False),
        sa.Column("currency", sa.String(3), server_default="KES", nullable=False),
        sa.ForeignKeyConstraint(
            ["journal_batch_id"],
            ["uvse_finance_journal_batch.id"],
            ondelete="RESTRICT",
            name=op.f("fk_finance_journal_entry_batch"),
        ),
        sa.ForeignKeyConstraint(
            ["account_id"],
            ["uvse_finance_account.id"],
            ondelete="RESTRICT",
            name=op.f("fk_finance_entry_account"),
        ),
        sa.CheckConstraint(
            "line_number > 0", name=op.f("ck_uvse_finance_journal_entry_line_number")
        ),
        sa.CheckConstraint(
            "direction IN ('debit','credit')", name=op.f("ck_uvse_finance_journal_entry_direction")
        ),
        sa.CheckConstraint("amount_minor > 0", name=op.f("ck_uvse_finance_journal_entry_amount")),
        sa.CheckConstraint("currency = 'KES'", name=op.f("ck_uvse_finance_journal_entry_currency")),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_uvse_finance_journal_entry")),
        sa.UniqueConstraint(
            "journal_batch_id", "line_number", name=op.f("uq_uvse_finance_journal_line")
        ),
    )
    op.create_index(
        "ix_uvse_finance_journal_entry_account",
        "uvse_finance_journal_entry",
        ["account_id", "journal_batch_id"],
    )
    op.create_table(
        "uvse_finance_wallet_balance",
        sa.Column("wallet_id", sa.Uuid(), nullable=False),
        sa.Column("posted_minor", sa.BigInteger(), server_default="0", nullable=False),
        sa.Column("held_minor", sa.BigInteger(), server_default="0", nullable=False),
        sa.Column("version", sa.Integer(), server_default="1", nullable=False),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.ForeignKeyConstraint(["wallet_id"], ["uvse_finance_wallet.id"], ondelete="RESTRICT"),
        sa.CheckConstraint("posted_minor >= 0", name=op.f("ck_uvse_finance_wallet_balance_posted")),
        sa.CheckConstraint(
            "held_minor >= 0 AND held_minor <= posted_minor",
            name=op.f("ck_uvse_finance_wallet_balance_held"),
        ),
        sa.CheckConstraint("version > 0", name=op.f("ck_uvse_finance_wallet_balance_version")),
        sa.PrimaryKeyConstraint("wallet_id", name=op.f("pk_uvse_finance_wallet_balance")),
    )
    op.create_table(
        "uvse_finance_hold",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("wallet_id", sa.Uuid(), nullable=False),
        sa.Column("source_type", sa.String(80), nullable=False),
        sa.Column("source_id", sa.Uuid(), nullable=False),
        sa.Column("amount_minor", sa.BigInteger(), nullable=False),
        sa.Column("state", sa.String(16), server_default="active", nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.Column("finalized_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["wallet_id"], ["uvse_finance_wallet.id"], ondelete="RESTRICT"),
        sa.CheckConstraint("amount_minor > 0", name=op.f("ck_uvse_finance_hold_amount")),
        sa.CheckConstraint(
            "state IN ('active','released','consumed','expired')",
            name=op.f("ck_uvse_finance_hold_state"),
        ),
        sa.CheckConstraint(
            "(state = 'active' AND finalized_at IS NULL) OR (state <> 'active' AND finalized_at IS NOT NULL)",
            name=op.f("ck_uvse_finance_hold_finalized"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_uvse_finance_hold")),
        sa.UniqueConstraint("source_type", "source_id", name=op.f("uq_uvse_finance_hold_source")),
    )
    op.create_index(
        "ix_uvse_finance_hold_wallet_state", "uvse_finance_hold", ["wallet_id", "state"]
    )
    op.create_table(
        "uvse_finance_reconciliation_finding",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("wallet_id", sa.Uuid(), nullable=True),
        sa.Column("finding_type", sa.String(40), nullable=False),
        sa.Column("expected_minor", sa.BigInteger(), nullable=True),
        sa.Column("observed_minor", sa.BigInteger(), nullable=True),
        sa.Column("state", sa.String(16), server_default="open", nullable=False),
        sa.Column(
            "detected_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["wallet_id"], ["uvse_finance_wallet.id"], ondelete="RESTRICT"),
        sa.CheckConstraint(
            "finding_type IN ('wallet_balance_mismatch','hold_balance_mismatch')",
            name=op.f("ck_uvse_finance_reconciliation_finding_finding_type"),
        ),
        sa.CheckConstraint(
            "state IN ('open','resolved')",
            name=op.f("ck_uvse_finance_reconciliation_finding_state"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_uvse_finance_reconciliation_finding")),
    )
    op.create_index(
        "ix_uvse_finance_reconciliation_open",
        "uvse_finance_reconciliation_finding",
        ["state", "detected_at"],
    )
    op.create_index(
        "uq_finance_reconciliation_active_wallet_type",
        "uvse_finance_reconciliation_finding",
        ["wallet_id", "finding_type"],
        unique=True,
        postgresql_where=sa.text("state = 'open' AND wallet_id IS NOT NULL"),
    )
    op.execute("""
        CREATE FUNCTION uvse_reject_finance_journal_mutation() RETURNS trigger AS $$
        BEGIN RAISE EXCEPTION 'finance journal is append-only' USING ERRCODE = '55000'; END;
        $$ LANGUAGE plpgsql
    """)
    for table in ("uvse_finance_journal_batch", "uvse_finance_journal_entry"):
        op.execute(
            f"CREATE TRIGGER {table}_append_only BEFORE UPDATE OR DELETE ON {table} FOR EACH ROW EXECUTE FUNCTION uvse_reject_finance_journal_mutation()"
        )
        op.execute(
            f"CREATE TRIGGER {table}_no_truncate BEFORE TRUNCATE ON {table} FOR EACH STATEMENT EXECUTE FUNCTION uvse_reject_finance_journal_mutation()"
        )


def downgrade() -> None:
    connection = op.get_bind()
    tables = (
        "uvse_finance_account",
        "uvse_finance_journal_entry",
        "uvse_finance_journal_batch",
        "uvse_finance_wallet",
        "uvse_finance_wallet_balance",
        "uvse_finance_hold",
        "uvse_finance_reconciliation_finding",
    )
    if any(
        connection.scalar(sa.text(f"SELECT EXISTS (SELECT 1 FROM {table})")) for table in tables
    ):
        raise RuntimeError("Finance ledger evidence prevents downgrade")
    for table in ("uvse_finance_journal_batch", "uvse_finance_journal_entry"):
        op.execute(f"DROP TRIGGER {table}_no_truncate ON {table}")
        op.execute(f"DROP TRIGGER {table}_append_only ON {table}")
    op.execute("DROP FUNCTION uvse_reject_finance_journal_mutation()")
    op.drop_index(
        "uq_finance_reconciliation_active_wallet_type",
        table_name="uvse_finance_reconciliation_finding",
    )
    op.drop_index(
        "ix_uvse_finance_reconciliation_open", table_name="uvse_finance_reconciliation_finding"
    )
    op.drop_table("uvse_finance_reconciliation_finding")
    op.drop_index("ix_uvse_finance_hold_wallet_state", table_name="uvse_finance_hold")
    op.drop_table("uvse_finance_hold")
    op.drop_table("uvse_finance_wallet_balance")
    op.drop_index("ix_uvse_finance_journal_entry_account", table_name="uvse_finance_journal_entry")
    op.drop_table("uvse_finance_journal_entry")
    op.drop_index("uq_finance_wallet_organization_owner_purpose", table_name="uvse_finance_wallet")
    op.drop_index("uq_finance_wallet_personal_owner", table_name="uvse_finance_wallet")
    op.drop_table("uvse_finance_wallet")
    op.drop_index("ix_uvse_finance_journal_batch_audit", table_name="uvse_finance_journal_batch")
    op.drop_table("uvse_finance_journal_batch")
    op.drop_table("uvse_finance_account")
