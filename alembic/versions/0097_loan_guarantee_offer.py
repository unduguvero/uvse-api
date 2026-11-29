"""Retain exact capped loan-guarantee offers and disclosure links."""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0097_loan_guarantee_offer"
down_revision: str | None = "0096_activation_recovery_history"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TABLE = "uvse_finance_loan_guarantee_offer"


def upgrade() -> None:
    op.create_table(
        _TABLE,
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("application_id", sa.Uuid(), nullable=False),
        sa.Column("guarantor_identity_id", sa.Uuid(), nullable=False),
        sa.Column("guarantor_membership_id", sa.Uuid(), nullable=False),
        sa.Column("guarantor_cbo_id", sa.Uuid(), nullable=False),
        sa.Column("guarantor_branch_id", sa.Uuid(), nullable=False),
        sa.Column("maximum_liability_minor", sa.BigInteger(), nullable=False),
        sa.Column("terms_digest", sa.String(64), nullable=False),
        sa.Column("disclosure_version", sa.Integer(), nullable=False),
        sa.Column("disclosure_digest", sa.String(64), nullable=False),
        sa.Column("state", sa.String(8), server_default="offered", nullable=False),
        sa.Column("offered_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("offer_audit_record_id", sa.Uuid(), nullable=False),
        sa.CheckConstraint(
            "state = 'offered'", name=op.f("ck_uvse_finance_loan_guarantee_offer_state")
        ),
        sa.CheckConstraint(
            "maximum_liability_minor > 0",
            name=op.f("ck_uvse_finance_loan_guarantee_offer_liability"),
        ),
        sa.CheckConstraint(
            "terms_digest ~ '^[a-f0-9]{64}$'",
            name=op.f("ck_uvse_finance_loan_guarantee_offer_terms_digest"),
        ),
        sa.CheckConstraint(
            "disclosure_digest ~ '^[a-f0-9]{64}$'",
            name=op.f("ck_uvse_finance_loan_guarantee_offer_disclosure_digest"),
        ),
        sa.CheckConstraint(
            "expires_at = offered_at + interval '168 hours'",
            name=op.f("ck_uvse_finance_loan_guarantee_offer_expiry"),
        ),
        sa.ForeignKeyConstraint(
            ["application_id"],
            ["uvse_finance_loan_application.id"],
            name=op.f(
                "fk_uvse_finance_loan_guarantee_offer_application_id_uvse_finance_loan_application"
            ),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["guarantor_membership_id", "guarantor_identity_id"],
            ["uvse_membership.id", "uvse_membership.user_id"],
            name="fk_finance_guarantee_offer_membership_identity",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["guarantor_membership_id", "guarantor_cbo_id"],
            ["uvse_membership.id", "uvse_membership.cbo_id"],
            name="fk_finance_guarantee_offer_membership_cbo",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["guarantor_cbo_id", "guarantor_branch_id"],
            ["uvse_organization.id", "uvse_organization.parent_id"],
            name="fk_finance_guarantee_offer_cbo_branch",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["offer_audit_record_id"],
            ["uvse_audit_record.id"],
            name=op.f(
                "fk_uvse_finance_loan_guarantee_offer_offer_audit_record_id_uvse_audit_record"
            ),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_uvse_finance_loan_guarantee_offer")),
        sa.UniqueConstraint("offer_audit_record_id", name="uq_finance_guarantee_offer_audit"),
    )
    op.create_index(
        "ix_finance_guarantee_offer_target",
        _TABLE,
        ["application_id", "guarantor_identity_id", "expires_at"],
    )
    op.create_index(
        "ix_finance_guarantee_offer_recipient",
        _TABLE,
        ["guarantor_identity_id", "guarantor_membership_id", "offered_at", "id"],
    )
    op.execute(
        """CREATE FUNCTION uvse_loan_guarantee_offer_guard() RETURNS trigger AS $$
        BEGIN
            IF TG_OP <> 'INSERT' THEN
                RAISE EXCEPTION 'Loan guarantee offer history is immutable' USING ERRCODE = '23514';
            END IF;
            IF NOT EXISTS (
                SELECT 1 FROM uvse_finance_loan_application a
                WHERE a.id = NEW.application_id AND a.borrower_identity_id <> NEW.guarantor_identity_id
                    AND a.terms_digest = NEW.terms_digest
                    AND a.requested_principal_minor >= NEW.maximum_liability_minor
                    AND a.state IN ('draft','security_pending')
                    AND (
                        a.cbo_organization_id = NEW.guarantor_cbo_id OR
                        a.same_branch_guarantor_allowed AND a.branch_organization_id = NEW.guarantor_branch_id
                    )
            ) THEN
                RAISE EXCEPTION 'Loan guarantee offer does not match the application' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql"""
    )
    op.execute(
        f"CREATE TRIGGER uvse_loan_guarantee_offer_change BEFORE INSERT OR UPDATE OR DELETE ON {_TABLE} "
        "FOR EACH ROW EXECUTE FUNCTION uvse_loan_guarantee_offer_guard()"
    )
    op.execute(
        f"CREATE TRIGGER uvse_loan_guarantee_offer_no_truncate BEFORE TRUNCATE ON {_TABLE} "
        "FOR EACH STATEMENT EXECUTE FUNCTION uvse_loan_guarantee_offer_guard()"
    )


def downgrade() -> None:
    if op.get_bind().scalar(sa.text(f"SELECT 1 FROM {_TABLE} LIMIT 1")):
        raise RuntimeError("Loan guarantee offer history must be retained")
    op.drop_table(_TABLE)
    op.execute("DROP FUNCTION uvse_loan_guarantee_offer_guard()")
