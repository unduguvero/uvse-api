"""Preserve the exact invited member's guarantee disclosure decision."""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0098_loan_guarantee_decision"
down_revision: str | None = "0097_loan_guarantee_offer"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TABLE = "uvse_finance_loan_guarantee_decision"


def upgrade() -> None:
    op.create_table(
        _TABLE,
        sa.Column("offer_id", sa.Uuid(), nullable=False),
        sa.Column("guarantor_identity_id", sa.Uuid(), nullable=False),
        sa.Column("disclosure_digest", sa.String(64), nullable=False),
        sa.Column("state", sa.String(8), nullable=False),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("decision_audit_record_id", sa.Uuid(), nullable=False),
        sa.CheckConstraint(
            "state IN ('accepted','declined')",
            name=op.f("ck_uvse_finance_loan_guarantee_decision_state"),
        ),
        sa.CheckConstraint(
            "disclosure_digest ~ '^[a-f0-9]{64}$'",
            name=op.f("ck_uvse_finance_loan_guarantee_decision_disclosure_digest"),
        ),
        sa.ForeignKeyConstraint(
            ["offer_id"],
            ["uvse_finance_loan_guarantee_offer.id"],
            name=op.f(
                "fk_uvse_finance_loan_guarantee_decision_offer_id_uvse_finance_loan_guarantee_offer"
            ),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["guarantor_identity_id"],
            ["uvse_identity.id"],
            name=op.f(
                "fk_uvse_finance_loan_guarantee_decision_guarantor_identity_id_uvse_identity"
            ),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["decision_audit_record_id"],
            ["uvse_audit_record.id"],
            name=op.f(
                "fk_uvse_finance_loan_guarantee_decision_decision_audit_record_id_uvse_audit_record"
            ),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("offer_id", name=op.f("pk_uvse_finance_loan_guarantee_decision")),
        sa.UniqueConstraint("decision_audit_record_id", name="uq_finance_guarantee_decision_audit"),
    )
    op.execute(
        """CREATE FUNCTION uvse_loan_guarantee_decision_guard() RETURNS trigger AS $$
        BEGIN
            IF TG_OP <> 'INSERT' THEN
                RAISE EXCEPTION 'Loan guarantee decision history is immutable' USING ERRCODE = '23514';
            END IF;
            IF NOT EXISTS (
                SELECT 1 FROM uvse_finance_loan_guarantee_offer o
                WHERE o.id = NEW.offer_id AND o.guarantor_identity_id = NEW.guarantor_identity_id
                    AND o.disclosure_digest = NEW.disclosure_digest
                    AND NEW.decided_at >= o.offered_at AND NEW.decided_at < o.expires_at
            ) THEN
                RAISE EXCEPTION 'Loan guarantee decision does not match the offer' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql"""
    )
    op.execute(
        f"CREATE TRIGGER uvse_loan_guarantee_decision_change BEFORE INSERT OR UPDATE OR DELETE ON {_TABLE} "
        "FOR EACH ROW EXECUTE FUNCTION uvse_loan_guarantee_decision_guard()"
    )
    op.execute(
        f"CREATE TRIGGER uvse_loan_guarantee_decision_no_truncate BEFORE TRUNCATE ON {_TABLE} "
        "FOR EACH STATEMENT EXECUTE FUNCTION uvse_loan_guarantee_decision_guard()"
    )


def downgrade() -> None:
    if op.get_bind().scalar(sa.text(f"SELECT 1 FROM {_TABLE} LIMIT 1")):
        raise RuntimeError("Loan guarantee decision history must be retained")
    op.drop_table(_TABLE)
    op.execute("DROP FUNCTION uvse_loan_guarantee_decision_guard()")
