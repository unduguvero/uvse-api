"""Bind withdrawal quotes to audited wallet-specific destination evidence."""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0088_withdrawal_destinations"
down_revision: str | None = "0087_cbo_sub_notice_policy"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TABLE = "uvse_finance_withdrawal_destination"
_QUOTE = "uvse_finance_quote"
_QUOTE_CHECK = "ck_uvse_finance_quote_withdrawal_destination"
_QUOTE_FK = "fk_finance_quote_withdrawal_destination"


def upgrade() -> None:
    op.create_table(
        _TABLE,
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("wallet_id", sa.Uuid(), nullable=False),
        sa.Column("phone_digest", sa.String(64), nullable=False),
        sa.Column(
            "verified_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.clock_timestamp(),
        ),
        sa.Column("verification_audit_id", sa.Uuid(), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True)),
        sa.Column("revocation_audit_id", sa.Uuid()),
        sa.ForeignKeyConstraint(["wallet_id"], ["uvse_finance_wallet.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(
            ["verification_audit_id"], ["uvse_audit_record.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["revocation_audit_id"], ["uvse_audit_record.id"], ondelete="RESTRICT"
        ),
        sa.UniqueConstraint("id", "wallet_id", name="uq_finance_withdrawal_destination_wallet"),
        sa.CheckConstraint("phone_digest ~ '^[a-f0-9]{64}$'", name="digest"),
        sa.CheckConstraint(
            "(revoked_at IS NULL AND revocation_audit_id IS NULL) OR "
            "(revoked_at IS NOT NULL AND revoked_at >= verified_at AND revocation_audit_id IS NOT NULL)",
            name="revocation",
        ),
    )
    op.create_index(
        "uq_finance_active_withdrawal_destination",
        _TABLE,
        ["wallet_id", "phone_digest"],
        unique=True,
        postgresql_where=sa.text("revoked_at IS NULL"),
    )
    op.add_column(_QUOTE, sa.Column("withdrawal_destination_id", sa.Uuid()))
    op.create_check_constraint(
        op.f(_QUOTE_CHECK),
        _QUOTE,
        "withdrawal_destination_id IS NULL OR operation = 'withdrawal'",
    )
    op.create_foreign_key(
        _QUOTE_FK,
        _QUOTE,
        _TABLE,
        ["withdrawal_destination_id", "source_wallet_id"],
        ["id", "wallet_id"],
        ondelete="RESTRICT",
    )
    op.execute(
        """CREATE FUNCTION uvse_withdrawal_destination_guard() RETURNS trigger AS $$
        BEGIN
            IF TG_OP <> 'UPDATE' OR OLD.revoked_at IS NOT NULL OR NEW.revoked_at IS NULL OR
               (OLD.id, OLD.wallet_id, OLD.phone_digest, OLD.verified_at, OLD.verification_audit_id)
               IS DISTINCT FROM
               (NEW.id, NEW.wallet_id, NEW.phone_digest, NEW.verified_at, NEW.verification_audit_id)
            THEN
                RAISE EXCEPTION 'withdrawal destination evidence is immutable' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql"""
    )
    op.execute(
        f"CREATE TRIGGER uvse_withdrawal_destination_history BEFORE UPDATE OR DELETE ON {_TABLE} "
        "FOR EACH ROW EXECUTE FUNCTION uvse_withdrawal_destination_guard()"
    )
    op.execute(
        f"CREATE TRIGGER uvse_withdrawal_destination_no_truncate BEFORE TRUNCATE ON {_TABLE} "
        "FOR EACH STATEMENT EXECUTE FUNCTION uvse_withdrawal_destination_guard()"
    )
    op.execute(
        """CREATE FUNCTION uvse_withdrawal_quote_destination_guard() RETURNS trigger AS $$
        BEGIN
            IF OLD.withdrawal_destination_id IS DISTINCT FROM NEW.withdrawal_destination_id THEN
                RAISE EXCEPTION 'withdrawal quote destination is immutable' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql"""
    )
    op.execute(
        f"CREATE TRIGGER uvse_withdrawal_quote_destination_immutable "
        f"BEFORE UPDATE OF withdrawal_destination_id ON {_QUOTE} "
        "FOR EACH ROW EXECUTE FUNCTION uvse_withdrawal_quote_destination_guard()"
    )


def downgrade() -> None:
    if op.get_bind().scalar(sa.text(f"SELECT 1 FROM {_TABLE} LIMIT 1")):
        raise RuntimeError("Withdrawal destination evidence must be retained")
    op.execute(f"DROP TRIGGER uvse_withdrawal_quote_destination_immutable ON {_QUOTE}")
    op.execute("DROP FUNCTION uvse_withdrawal_quote_destination_guard()")
    op.drop_constraint(_QUOTE_FK, _QUOTE, type_="foreignkey")
    op.drop_constraint(op.f(_QUOTE_CHECK), _QUOTE, type_="check")
    op.drop_column(_QUOTE, "withdrawal_destination_id")
    op.drop_table(_TABLE)
    op.execute("DROP FUNCTION uvse_withdrawal_destination_guard()")
