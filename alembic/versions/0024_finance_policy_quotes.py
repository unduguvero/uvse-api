"""Add versioned KES fee/approval policies and immutable quotes.

Revision ID: 0024_finance_policy_quotes
Revises: 0023_finance_ledger_base
"""

import sqlalchemy as sa

from alembic import op

revision = "0024_finance_policy_quotes"
down_revision = "0023_finance_ledger_base"
branch_labels = None
depends_on = None

_SEED_FEE_ID = "00000000-0000-4000-8000-000000002402"
_SEED_APPROVAL_ID = "00000000-0000-4000-8000-000000002403"
_SEED_TIER_ID = "00000000-0000-4000-8000-000000002404"


def upgrade() -> None:
    op.create_table(
        "uvse_finance_fee_policy",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("policy_key", sa.String(80), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("state", sa.String(16), server_default="draft", nullable=False),
        sa.Column("currency", sa.String(3), server_default="KES", nullable=False),
        sa.Column("threshold_minor", sa.BigInteger(), nullable=False),
        sa.Column("rate_basis_points", sa.Integer(), nullable=False),
        sa.Column("provider_charge_minor", sa.BigInteger(), server_default="0", nullable=False),
        sa.Column("fee_basis", sa.String(24), server_default="full_payout", nullable=False),
        sa.Column("rounding", sa.String(16), server_default="half_up", nullable=False),
        sa.Column("created_by", sa.Uuid(), nullable=True),
        sa.Column("created_audit_record_id", sa.Uuid(), nullable=True),
        sa.Column("published_audit_record_id", sa.Uuid(), nullable=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.Column("published_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("effective_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["created_by"], ["uvse_identity.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(
            ["created_audit_record_id"], ["uvse_audit_record.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["published_audit_record_id"], ["uvse_audit_record.id"], ondelete="RESTRICT"
        ),
        sa.CheckConstraint("version > 0", name=op.f("ck_uvse_finance_fee_policy_version")),
        sa.CheckConstraint(
            "state IN ('draft','published','retired')",
            name=op.f("ck_uvse_finance_fee_policy_state"),
        ),
        sa.CheckConstraint("currency = 'KES'", name=op.f("ck_uvse_finance_fee_policy_currency")),
        sa.CheckConstraint(
            "threshold_minor >= 0", name=op.f("ck_uvse_finance_fee_policy_threshold")
        ),
        sa.CheckConstraint(
            "rate_basis_points BETWEEN 0 AND 10000", name=op.f("ck_uvse_finance_fee_policy_rate")
        ),
        sa.CheckConstraint(
            "provider_charge_minor = 0", name=op.f("ck_uvse_finance_fee_policy_provider_charge")
        ),
        sa.CheckConstraint(
            "fee_basis = 'full_payout'", name=op.f("ck_uvse_finance_fee_policy_fee_basis")
        ),
        sa.CheckConstraint(
            "rounding = 'half_up'", name=op.f("ck_uvse_finance_fee_policy_rounding")
        ),
        sa.CheckConstraint(
            "(state = 'draft' AND published_at IS NULL AND effective_at IS NULL) OR "
            "(state IN ('published','retired') AND published_at IS NOT NULL AND effective_at IS NOT NULL)",
            name=op.f("ck_uvse_finance_fee_policy_publication"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_uvse_finance_fee_policy")),
        sa.UniqueConstraint("policy_key", "version", name="uq_finance_fee_policy_version"),
    )
    op.create_index(
        "ix_finance_fee_policy_effective",
        "uvse_finance_fee_policy",
        ["policy_key", "state", "effective_at"],
    )

    op.create_table(
        "uvse_finance_approval_policy",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("policy_key", sa.String(80), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("state", sa.String(16), server_default="draft", nullable=False),
        sa.Column("created_by", sa.Uuid(), nullable=True),
        sa.Column("created_audit_record_id", sa.Uuid(), nullable=True),
        sa.Column("published_audit_record_id", sa.Uuid(), nullable=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.Column("published_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("effective_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["created_by"], ["uvse_identity.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(
            ["created_audit_record_id"], ["uvse_audit_record.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["published_audit_record_id"], ["uvse_audit_record.id"], ondelete="RESTRICT"
        ),
        sa.CheckConstraint("version > 0", name=op.f("ck_uvse_finance_approval_policy_version")),
        sa.CheckConstraint(
            "state IN ('draft','published','retired')",
            name=op.f("ck_uvse_finance_approval_policy_state"),
        ),
        sa.CheckConstraint(
            "(state = 'draft' AND published_at IS NULL AND effective_at IS NULL) OR "
            "(state IN ('published','retired') AND published_at IS NOT NULL AND effective_at IS NOT NULL)",
            name=op.f("ck_uvse_finance_approval_policy_publication"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_uvse_finance_approval_policy")),
        sa.UniqueConstraint("policy_key", "version", name="uq_finance_approval_policy_version"),
    )
    op.create_index(
        "ix_finance_approval_policy_effective",
        "uvse_finance_approval_policy",
        ["policy_key", "state", "effective_at"],
    )

    op.create_table(
        "uvse_finance_approval_tier",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("policy_id", sa.Uuid(), nullable=False),
        sa.Column("minimum_amount_minor", sa.BigInteger(), nullable=False),
        sa.Column("additional_approvals", sa.Integer(), nullable=False),
        sa.ForeignKeyConstraint(
            ["policy_id"], ["uvse_finance_approval_policy.id"], ondelete="RESTRICT"
        ),
        sa.CheckConstraint(
            "minimum_amount_minor >= 0", name=op.f("ck_uvse_finance_approval_tier_minimum_amount")
        ),
        sa.CheckConstraint(
            "additional_approvals BETWEEN 0 AND 10",
            name=op.f("ck_uvse_finance_approval_tier_additional_approvals"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_uvse_finance_approval_tier")),
        sa.UniqueConstraint(
            "policy_id", "minimum_amount_minor", name="uq_finance_approval_tier_threshold"
        ),
    )
    op.create_index(
        "ix_finance_approval_tier_order",
        "uvse_finance_approval_tier",
        ["policy_id", "minimum_amount_minor"],
    )

    op.create_table(
        "uvse_finance_quote",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("actor_id", sa.Uuid(), nullable=False),
        sa.Column("source_wallet_id", sa.Uuid(), nullable=False),
        sa.Column("destination_wallet_id", sa.Uuid(), nullable=True),
        sa.Column("operation", sa.String(24), nullable=False),
        sa.Column("currency", sa.String(3), server_default="KES", nullable=False),
        sa.Column("amount_minor", sa.BigInteger(), nullable=False),
        sa.Column("platform_fee_minor", sa.BigInteger(), server_default="0", nullable=False),
        sa.Column("provider_charge_minor", sa.BigInteger(), server_default="0", nullable=False),
        sa.Column("total_debit_minor", sa.BigInteger(), nullable=False),
        sa.Column("fee_policy_id", sa.Uuid(), nullable=False),
        sa.Column("approval_policy_id", sa.Uuid(), nullable=False),
        sa.Column("fee_policy_version", sa.Integer(), nullable=False),
        sa.Column("approval_policy_version", sa.Integer(), nullable=False),
        sa.Column("required_source_approvals", sa.Integer(), nullable=False),
        sa.Column("snapshot_digest", sa.String(64), nullable=False),
        sa.Column("audit_record_id", sa.Uuid(), nullable=False),
        sa.Column("state", sa.String(16), server_default="issued", nullable=False),
        sa.Column("invalidation_reason", sa.String(32), nullable=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["actor_id"], ["uvse_identity.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(
            ["source_wallet_id"], ["uvse_finance_wallet.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["destination_wallet_id"], ["uvse_finance_wallet.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["fee_policy_id"], ["uvse_finance_fee_policy.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["approval_policy_id"], ["uvse_finance_approval_policy.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(["audit_record_id"], ["uvse_audit_record.id"], ondelete="RESTRICT"),
        sa.CheckConstraint(
            "operation IN ('internal_transfer','withdrawal')",
            name=op.f("ck_uvse_finance_quote_operation"),
        ),
        sa.CheckConstraint("currency = 'KES'", name=op.f("ck_uvse_finance_quote_currency")),
        sa.CheckConstraint("amount_minor > 0", name=op.f("ck_uvse_finance_quote_amount")),
        sa.CheckConstraint(
            "platform_fee_minor >= 0", name=op.f("ck_uvse_finance_quote_platform_fee")
        ),
        sa.CheckConstraint(
            "provider_charge_minor = 0", name=op.f("ck_uvse_finance_quote_provider_charge")
        ),
        sa.CheckConstraint(
            "total_debit_minor = amount_minor + platform_fee_minor",
            name=op.f("ck_uvse_finance_quote_total"),
        ),
        sa.CheckConstraint(
            "required_source_approvals BETWEEN 0 AND 11",
            name=op.f("ck_uvse_finance_quote_approvals"),
        ),
        sa.CheckConstraint(
            "state IN ('issued','expired','invalidated','consumed')",
            name=op.f("ck_uvse_finance_quote_state"),
        ),
        sa.CheckConstraint(
            "(state = 'issued' AND invalidation_reason IS NULL) OR "
            "(state = 'expired' AND invalidation_reason = 'expired') OR "
            "(state = 'invalidated' AND invalidation_reason IN ('policy_changed','authorization_changed')) OR "
            "(state = 'consumed' AND invalidation_reason IS NULL)",
            name=op.f("ck_uvse_finance_quote_invalidation_reason"),
        ),
        sa.CheckConstraint(
            "(operation = 'internal_transfer' AND destination_wallet_id IS NOT NULL) OR "
            "(operation = 'withdrawal' AND destination_wallet_id IS NULL)",
            name=op.f("ck_uvse_finance_quote_destination"),
        ),
        sa.CheckConstraint(
            "length(snapshot_digest) = 64", name=op.f("ck_uvse_finance_quote_snapshot_digest")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_uvse_finance_quote")),
    )
    op.create_index(
        "ix_finance_quote_actor_created", "uvse_finance_quote", ["actor_id", "created_at"]
    )
    op.create_index("ix_finance_quote_expiry", "uvse_finance_quote", ["state", "expires_at"])

    op.execute("""
        CREATE FUNCTION uvse_reject_published_finance_policy_mutation() RETURNS trigger AS $$
        BEGIN
            IF TG_OP = 'TRUNCATE' THEN
                RAISE EXCEPTION 'published finance policy is immutable' USING ERRCODE = '55000';
            END IF;
            IF TG_TABLE_NAME = 'uvse_finance_approval_tier' THEN
                IF TG_OP <> 'DELETE' AND EXISTS (
                    SELECT 1 FROM uvse_finance_approval_policy
                    WHERE id = NEW.policy_id AND state <> 'draft'
                ) OR TG_OP <> 'INSERT' AND EXISTS (
                    SELECT 1 FROM uvse_finance_approval_policy
                    WHERE id = OLD.policy_id AND state <> 'draft'
                ) THEN
                    RAISE EXCEPTION 'published finance policy is immutable' USING ERRCODE = '55000';
                END IF;
                RETURN COALESCE(NEW, OLD);
            END IF;
            IF TG_OP = 'DELETE' AND OLD.state <> 'draft' OR
               TG_OP = 'UPDATE' AND OLD.state <> 'draft' THEN
                RAISE EXCEPTION 'published finance policy is immutable' USING ERRCODE = '55000';
            END IF;
            IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql
    """)
    for table in ("uvse_finance_fee_policy", "uvse_finance_approval_policy"):
        op.execute(
            f"CREATE TRIGGER {table}_immutable BEFORE UPDATE OR DELETE ON {table} "
            "FOR EACH ROW EXECUTE FUNCTION uvse_reject_published_finance_policy_mutation()"
        )
        op.execute(
            f"CREATE TRIGGER {table}_no_truncate BEFORE TRUNCATE ON {table} "
            "FOR EACH STATEMENT EXECUTE FUNCTION uvse_reject_published_finance_policy_mutation()"
        )
    op.execute(
        "CREATE TRIGGER uvse_finance_approval_tier_immutable BEFORE INSERT OR UPDATE OR DELETE "
        "ON uvse_finance_approval_tier FOR EACH ROW "
        "EXECUTE FUNCTION uvse_reject_published_finance_policy_mutation()"
    )

    op.execute("""
        CREATE FUNCTION uvse_reject_finance_quote_snapshot_mutation() RETURNS trigger AS $$
        BEGIN
            IF TG_OP <> 'UPDATE' THEN
                RAISE EXCEPTION 'finance quote snapshot is immutable' USING ERRCODE = '55000';
            END IF;
            IF ROW(NEW.id, NEW.actor_id, NEW.source_wallet_id, NEW.destination_wallet_id,
                    NEW.operation, NEW.currency, NEW.amount_minor, NEW.platform_fee_minor,
                    NEW.provider_charge_minor, NEW.total_debit_minor, NEW.fee_policy_id,
                    NEW.approval_policy_id, NEW.fee_policy_version, NEW.approval_policy_version,
                    NEW.required_source_approvals, NEW.snapshot_digest, NEW.audit_record_id,
                    NEW.created_at, NEW.expires_at)
                IS DISTINCT FROM
                ROW(OLD.id, OLD.actor_id, OLD.source_wallet_id, OLD.destination_wallet_id,
                    OLD.operation, OLD.currency, OLD.amount_minor, OLD.platform_fee_minor,
                    OLD.provider_charge_minor, OLD.total_debit_minor, OLD.fee_policy_id,
                    OLD.approval_policy_id, OLD.fee_policy_version, OLD.approval_policy_version,
                    OLD.required_source_approvals, OLD.snapshot_digest, OLD.audit_record_id,
                    OLD.created_at, OLD.expires_at)
                OR NOT (OLD.state = 'issued' AND NEW.state IN ('expired','invalidated','consumed')) THEN
                RAISE EXCEPTION 'finance quote snapshot is immutable' USING ERRCODE = '55000';
            END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql
    """)
    op.execute(
        "CREATE TRIGGER uvse_finance_quote_immutable BEFORE UPDATE OR DELETE "
        "ON uvse_finance_quote FOR EACH ROW "
        "EXECUTE FUNCTION uvse_reject_finance_quote_snapshot_mutation()"
    )
    op.execute(
        "CREATE TRIGGER uvse_finance_quote_no_truncate BEFORE TRUNCATE ON uvse_finance_quote "
        "FOR EACH STATEMENT EXECUTE FUNCTION uvse_reject_finance_quote_snapshot_mutation()"
    )

    op.execute(
        "INSERT INTO uvse_finance_fee_policy "
        "(id,policy_key,version,state,currency,threshold_minor,rate_basis_points,"
        "provider_charge_minor,fee_basis,rounding,created_audit_record_id,"
        "published_audit_record_id,published_at,effective_at) VALUES "
        f"('{_SEED_FEE_ID}','kes.withdrawal.platform',1,'published','KES',20000,200,0,"
        "'full_payout','half_up',NULL,NULL,now(),now())"
    )
    op.execute(
        "INSERT INTO uvse_finance_approval_policy "
        "(id,policy_key,version,state,created_audit_record_id,published_audit_record_id,"
        "published_at,effective_at) VALUES "
        f"('{_SEED_APPROVAL_ID}','finance.organization.source_approval',1,'draft',"
        "NULL,NULL,NULL,NULL)"
    )
    op.execute(
        "INSERT INTO uvse_finance_approval_tier "
        f"(id,policy_id,minimum_amount_minor,additional_approvals) VALUES "
        f"('{_SEED_TIER_ID}','{_SEED_APPROVAL_ID}',0,0)"
    )
    op.execute(
        "UPDATE uvse_finance_approval_policy SET state='published', "
        "published_at=now(), effective_at=now() "
        f"WHERE id='{_SEED_APPROVAL_ID}'"
    )


def downgrade() -> None:
    connection = op.get_bind()
    if connection.scalar(sa.text("SELECT EXISTS (SELECT 1 FROM uvse_finance_quote)")):
        raise RuntimeError("Finance quote evidence prevents downgrade")
    if connection.scalar(
        sa.text(
            "SELECT EXISTS (SELECT 1 FROM uvse_finance_fee_policy WHERE version > 1) "
            "OR EXISTS (SELECT 1 FROM uvse_finance_approval_policy WHERE version > 1)"
        )
    ):
        raise RuntimeError("Finance policy history prevents downgrade")
    op.drop_index("ix_finance_quote_expiry", table_name="uvse_finance_quote")
    op.drop_index("ix_finance_quote_actor_created", table_name="uvse_finance_quote")
    op.execute("DROP TRIGGER uvse_finance_quote_no_truncate ON uvse_finance_quote")
    op.execute("DROP TRIGGER uvse_finance_quote_immutable ON uvse_finance_quote")
    op.drop_table("uvse_finance_quote")
    op.execute("DROP FUNCTION uvse_reject_finance_quote_snapshot_mutation()")
    op.execute("DROP TRIGGER uvse_finance_approval_tier_immutable ON uvse_finance_approval_tier")
    for table in ("uvse_finance_fee_policy", "uvse_finance_approval_policy"):
        op.execute(f"DROP TRIGGER {table}_no_truncate ON {table}")
        op.execute(f"DROP TRIGGER {table}_immutable ON {table}")
    op.execute("DROP FUNCTION uvse_reject_published_finance_policy_mutation()")
    op.drop_index("ix_finance_approval_tier_order", table_name="uvse_finance_approval_tier")
    op.drop_table("uvse_finance_approval_tier")
    op.drop_index("ix_finance_approval_policy_effective", table_name="uvse_finance_approval_policy")
    op.drop_table("uvse_finance_approval_policy")
    op.drop_index("ix_finance_fee_policy_effective", table_name="uvse_finance_fee_policy")
    op.drop_table("uvse_finance_fee_policy")
