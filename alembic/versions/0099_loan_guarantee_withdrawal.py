"""Preserve voluntary guarantee withdrawal as a separate audit record."""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0099_loan_guarantee_withdrawal"
down_revision: str | None = "0098_loan_guarantee_decision"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TABLE = "uvse_finance_loan_guarantee_withdrawal"


def upgrade() -> None:
    op.create_table(
        _TABLE,
        sa.Column("offer_id", sa.Uuid(), nullable=False),
        sa.Column("guarantor_identity_id", sa.Uuid(), nullable=False),
        sa.Column("withdrawn_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("withdrawal_audit_record_id", sa.Uuid(), nullable=False),
        sa.ForeignKeyConstraint(
            ["offer_id"],
            ["uvse_finance_loan_guarantee_decision.offer_id"],
            name=op.f(
                "fk_uvse_finance_loan_guarantee_withdrawal_offer_id_uvse_finance_loan_guarantee_decision"
            ),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["guarantor_identity_id"],
            ["uvse_identity.id"],
            name=op.f(
                "fk_uvse_finance_loan_guarantee_withdrawal_guarantor_identity_id_uvse_identity"
            ),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["withdrawal_audit_record_id"],
            ["uvse_audit_record.id"],
            name=op.f(
                "fk_uvse_finance_loan_guarantee_withdrawal_withdrawal_audit_record_id_uvse_audit_record"
            ),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("offer_id", name=op.f("pk_uvse_finance_loan_guarantee_withdrawal")),
        sa.UniqueConstraint(
            "withdrawal_audit_record_id", name="uq_finance_guarantee_withdrawal_audit"
        ),
    )
    op.execute(
        """CREATE FUNCTION uvse_loan_guarantee_withdrawal_guard() RETURNS trigger AS $$
        BEGIN
            IF TG_OP <> 'INSERT' THEN
                RAISE EXCEPTION 'Loan guarantee withdrawal history is immutable' USING ERRCODE = '23514';
            END IF;
            IF NOT EXISTS (
                SELECT 1 FROM uvse_finance_loan_guarantee_decision d
                JOIN uvse_finance_loan_guarantee_offer o ON o.id = d.offer_id
                JOIN uvse_finance_loan_application a ON a.id = o.application_id
                WHERE d.offer_id = NEW.offer_id AND d.guarantor_identity_id = NEW.guarantor_identity_id
                    AND d.state = 'accepted' AND NEW.withdrawn_at >= d.decided_at
                    AND a.state IN ('draft','security_pending','review_pending')
            ) THEN
                RAISE EXCEPTION 'Loan guarantee withdrawal must match uncommitted consent' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql"""
    )
    op.execute(
        f"CREATE TRIGGER uvse_loan_guarantee_withdrawal_change BEFORE INSERT OR UPDATE OR DELETE ON {_TABLE} "
        "FOR EACH ROW EXECUTE FUNCTION uvse_loan_guarantee_withdrawal_guard()"
    )
    op.execute(
        f"CREATE TRIGGER uvse_loan_guarantee_withdrawal_no_truncate BEFORE TRUNCATE ON {_TABLE} "
        "FOR EACH STATEMENT EXECUTE FUNCTION uvse_loan_guarantee_withdrawal_guard()"
    )


def downgrade() -> None:
    if op.get_bind().scalar(sa.text(f"SELECT 1 FROM {_TABLE} LIMIT 1")):
        raise RuntimeError("Loan guarantee withdrawal history must be retained")
    op.drop_table(_TABLE)
    op.execute("DROP FUNCTION uvse_loan_guarantee_withdrawal_guard()")
