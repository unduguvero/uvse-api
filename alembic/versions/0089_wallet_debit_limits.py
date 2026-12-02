"""Version sandbox wallet debit limits and link admitted requests to their policy."""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0089_wallet_debit_limits"
down_revision: str | None = "0088_withdrawal_destinations"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_POLICY = "uvse_finance_debit_limit_policy"
_REQUEST = "uvse_finance_request"
_LIMIT_INDEX = "ix_finance_request_wallet_limit_usage"
_LIMIT_FK = "fk_finance_request_debit_limit_policy"


def upgrade() -> None:
    op.create_table(
        _POLICY,
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("time_zone", sa.String(64), nullable=False),
        sa.Column("member_transaction_minor", sa.BigInteger(), nullable=False),
        sa.Column("member_daily_minor", sa.BigInteger(), nullable=False),
        sa.Column("member_monthly_minor", sa.BigInteger(), nullable=False),
        sa.Column("organization_transaction_minor", sa.BigInteger(), nullable=False),
        sa.Column("organization_daily_minor", sa.BigInteger(), nullable=False),
        sa.Column("organization_monthly_minor", sa.BigInteger(), nullable=False),
        sa.Column("created_audit_id", sa.Uuid(), nullable=False),
        sa.Column("published_audit_id", sa.Uuid()),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.clock_timestamp(),
        ),
        sa.Column("published_at", sa.DateTime(timezone=True)),
        sa.UniqueConstraint("version", name="uq_finance_debit_limit_policy_version"),
        sa.CheckConstraint("version > 0", name="version"),
        sa.CheckConstraint(
            "0 < member_transaction_minor AND member_transaction_minor <= member_daily_minor "
            "AND member_daily_minor <= member_monthly_minor",
            name="member_ceiling_order",
        ),
        sa.CheckConstraint(
            "0 < organization_transaction_minor "
            "AND organization_transaction_minor <= organization_daily_minor "
            "AND organization_daily_minor <= organization_monthly_minor",
            name="organization_ceiling_order",
        ),
        sa.CheckConstraint(
            "(published_at IS NULL AND published_audit_id IS NULL) OR "
            "(published_at IS NOT NULL AND published_audit_id IS NOT NULL "
            "AND published_at >= created_at)",
            name="publication",
        ),
        sa.ForeignKeyConstraint(
            ["created_audit_id"], ["uvse_audit_record.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["published_audit_id"], ["uvse_audit_record.id"], ondelete="RESTRICT"
        ),
    )
    op.add_column(_REQUEST, sa.Column("debit_limit_policy_id", sa.Uuid()))
    op.create_foreign_key(
        _LIMIT_FK, _REQUEST, _POLICY, ["debit_limit_policy_id"], ["id"], ondelete="RESTRICT"
    )
    op.create_index(_LIMIT_INDEX, _REQUEST, ["source_wallet_id", "state", "settled_at"])
    op.execute(
        """CREATE FUNCTION uvse_debit_limit_policy_guard() RETURNS trigger AS $$
        BEGIN
            IF TG_OP <> 'UPDATE' OR OLD.published_at IS NOT NULL OR NEW.published_at IS NULL OR
               (to_jsonb(OLD) - 'published_at' - 'published_audit_id') IS DISTINCT FROM
               (to_jsonb(NEW) - 'published_at' - 'published_audit_id')
            THEN
                RAISE EXCEPTION 'wallet debit policy history is immutable' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql"""
    )
    op.execute(
        f"CREATE TRIGGER uvse_debit_limit_policy_history BEFORE UPDATE OR DELETE ON {_POLICY} "
        "FOR EACH ROW EXECUTE FUNCTION uvse_debit_limit_policy_guard()"
    )
    op.execute(
        f"CREATE TRIGGER uvse_debit_limit_policy_no_truncate BEFORE TRUNCATE ON {_POLICY} "
        "FOR EACH STATEMENT EXECUTE FUNCTION uvse_debit_limit_policy_guard()"
    )
    op.execute(
        """CREATE FUNCTION uvse_request_debit_limit_guard() RETURNS trigger AS $$
        BEGIN
            IF OLD.debit_limit_policy_id IS DISTINCT FROM NEW.debit_limit_policy_id THEN
                RAISE EXCEPTION 'wallet debit policy binding is immutable' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql"""
    )
    op.execute(
        f"CREATE TRIGGER uvse_request_debit_limit_immutable "
        f"BEFORE UPDATE OF debit_limit_policy_id ON {_REQUEST} "
        "FOR EACH ROW EXECUTE FUNCTION uvse_request_debit_limit_guard()"
    )


def downgrade() -> None:
    if op.get_bind().scalar(sa.text(f"SELECT 1 FROM {_POLICY} LIMIT 1")):
        raise RuntimeError("Wallet debit policy evidence must be retained")
    op.execute(f"DROP TRIGGER uvse_request_debit_limit_immutable ON {_REQUEST}")
    op.execute("DROP FUNCTION uvse_request_debit_limit_guard()")
    op.drop_index(_LIMIT_INDEX, table_name=_REQUEST)
    op.drop_constraint(_LIMIT_FK, _REQUEST, type_="foreignkey")
    op.drop_column(_REQUEST, "debit_limit_policy_id")
    op.drop_table(_POLICY)
    op.execute("DROP FUNCTION uvse_debit_limit_policy_guard()")
