"""Add versioned, disabled-by-default member lending product policies."""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0085_lending_product_policy"
down_revision: str | None = "0084_share_capital_purchase"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "uvse_finance_loan_product_policy",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("cbo_organization_id", sa.Uuid(), nullable=False),
        sa.Column(
            "cbo_organization_kind", sa.String(length=16), server_default="cbo", nullable=False
        ),
        sa.Column("branch_organization_id", sa.Uuid(), nullable=False),
        sa.Column(
            "branch_organization_kind",
            sa.String(length=16),
            server_default="branch",
            nullable=False,
        ),
        sa.Column("foundation_organization_id", sa.Uuid(), nullable=False),
        sa.Column(
            "foundation_organization_kind",
            sa.String(length=16),
            server_default="foundation",
            nullable=False,
        ),
        sa.Column("product_code", sa.String(length=80), nullable=False),
        sa.Column("rationale", sa.String(length=500), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("state", sa.String(length=16), server_default="draft", nullable=False),
        sa.Column("borrower_scope", sa.String(length=16), server_default="member", nullable=False),
        sa.Column("currency", sa.String(length=3), server_default="KES", nullable=False),
        sa.Column("collateral_multiple", sa.Integer(), server_default="3", nullable=False),
        sa.Column("four_x_approved", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column(
            "same_branch_guarantor_allowed",
            sa.Boolean(),
            server_default=sa.text("false"),
            nullable=False,
        ),
        sa.Column("interest_enabled", sa.Boolean(), nullable=True),
        sa.Column("interest_rate_basis_points", sa.Integer(), nullable=True),
        sa.Column("tenor_days", sa.Integer(), nullable=True),
        sa.Column("repayment_frequency", sa.String(length=80), nullable=True),
        sa.Column("product_limit_minor", sa.BigInteger(), nullable=True),
        sa.Column("affordability_policy_reference", sa.String(length=240), nullable=True),
        sa.Column("collateral_policy_reference", sa.String(length=240), nullable=True),
        sa.Column("penalty_policy_reference", sa.String(length=240), nullable=True),
        sa.Column("grace_period_days", sa.Integer(), nullable=True),
        sa.Column("approval_policy_reference", sa.String(length=240), nullable=True),
        sa.Column("provider_custody_approval_reference", sa.String(length=240), nullable=True),
        sa.Column("compliance_approval_reference", sa.String(length=240), nullable=True),
        sa.Column("operational_readiness_reference", sa.String(length=240), nullable=True),
        sa.Column("governance_approval_reference", sa.String(length=240), nullable=True),
        sa.Column("terms_digest", sa.String(length=64), nullable=True),
        sa.Column("is_enabled", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column("created_audit_record_id", sa.Uuid(), nullable=False),
        sa.Column("published_audit_record_id", sa.Uuid(), nullable=True),
        sa.Column("published_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.CheckConstraint(
            "cbo_organization_kind = 'cbo'",
            name=op.f("ck_uvse_finance_loan_product_policy_cbo_kind"),
        ),
        sa.CheckConstraint(
            "branch_organization_kind = 'branch'",
            name=op.f("ck_uvse_finance_loan_product_policy_branch_kind"),
        ),
        sa.CheckConstraint(
            "foundation_organization_kind = 'foundation'",
            name=op.f("ck_uvse_finance_loan_product_policy_foundation_kind"),
        ),
        sa.CheckConstraint(
            "length(trim(product_code)) BETWEEN 1 AND 80",
            name=op.f("ck_uvse_finance_loan_product_policy_product_code"),
        ),
        sa.CheckConstraint(
            "length(trim(rationale)) BETWEEN 1 AND 500",
            name=op.f("ck_uvse_finance_loan_product_policy_rationale"),
        ),
        sa.CheckConstraint("version > 0", name=op.f("ck_uvse_finance_loan_product_policy_version")),
        sa.CheckConstraint(
            "state IN ('draft','published')", name=op.f("ck_uvse_finance_loan_product_policy_state")
        ),
        sa.CheckConstraint(
            "borrower_scope = 'member'",
            name=op.f("ck_uvse_finance_loan_product_policy_borrower_scope"),
        ),
        sa.CheckConstraint(
            "currency = 'KES'", name=op.f("ck_uvse_finance_loan_product_policy_currency")
        ),
        sa.CheckConstraint(
            "collateral_multiple IN (3,4)",
            name=op.f("ck_uvse_finance_loan_product_policy_collateral_multiple"),
        ),
        sa.CheckConstraint(
            "interest_rate_basis_points IS NULL OR interest_rate_basis_points >= 0",
            name=op.f("ck_uvse_finance_loan_product_policy_interest_rate"),
        ),
        sa.CheckConstraint(
            "tenor_days IS NULL OR tenor_days > 0",
            name=op.f("ck_uvse_finance_loan_product_policy_tenor"),
        ),
        sa.CheckConstraint(
            "product_limit_minor IS NULL OR product_limit_minor > 0",
            name=op.f("ck_uvse_finance_loan_product_policy_product_limit"),
        ),
        sa.CheckConstraint(
            "grace_period_days IS NULL OR grace_period_days >= 0",
            name=op.f("ck_uvse_finance_loan_product_policy_grace_period"),
        ),
        sa.CheckConstraint(
            "terms_digest IS NULL OR terms_digest ~ '^[a-f0-9]{64}$'",
            name=op.f("ck_uvse_finance_loan_product_policy_terms_digest"),
        ),
        sa.CheckConstraint(
            "(state = 'draft' AND published_at IS NULL AND published_audit_record_id IS NULL) OR "
            "(state = 'published' AND published_at IS NOT NULL AND published_audit_record_id IS NOT NULL)",
            name=op.f("ck_uvse_finance_loan_product_policy_publication_evidence"),
        ),
        sa.CheckConstraint(
            "NOT is_enabled OR (state = 'published' AND interest_enabled IS NOT NULL "
            "AND (collateral_multiple = 3 OR four_x_approved = true) "
            "AND (interest_enabled = false OR interest_rate_basis_points IS NOT NULL) "
            "AND (interest_enabled = true OR interest_rate_basis_points IS NULL OR interest_rate_basis_points = 0) "
            "AND tenor_days IS NOT NULL AND repayment_frequency IS NOT NULL "
            "AND length(trim(repayment_frequency)) > 0 AND product_limit_minor IS NOT NULL "
            "AND affordability_policy_reference IS NOT NULL AND length(trim(affordability_policy_reference)) > 0 "
            "AND collateral_policy_reference IS NOT NULL AND length(trim(collateral_policy_reference)) > 0 "
            "AND penalty_policy_reference IS NOT NULL AND length(trim(penalty_policy_reference)) > 0 "
            "AND grace_period_days IS NOT NULL AND approval_policy_reference IS NOT NULL "
            "AND length(trim(approval_policy_reference)) > 0 "
            "AND provider_custody_approval_reference IS NOT NULL "
            "AND length(trim(provider_custody_approval_reference)) > 0 "
            "AND compliance_approval_reference IS NOT NULL AND length(trim(compliance_approval_reference)) > 0 "
            "AND operational_readiness_reference IS NOT NULL "
            "AND length(trim(operational_readiness_reference)) > 0 "
            "AND governance_approval_reference IS NOT NULL AND length(trim(governance_approval_reference)) > 0 "
            "AND terms_digest IS NOT NULL)",
            name=op.f("ck_uvse_finance_loan_product_policy_enabled_terms_ready"),
        ),
        sa.ForeignKeyConstraint(
            ["cbo_organization_id", "cbo_organization_kind"],
            ["uvse_organization.id", "uvse_organization.kind"],
            name=op.f("fk_finance_loan_policy_cbo"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["cbo_organization_id", "branch_organization_id"],
            ["uvse_organization.id", "uvse_organization.parent_id"],
            name=op.f("fk_finance_loan_policy_cbo_branch"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["branch_organization_id", "branch_organization_kind"],
            ["uvse_organization.id", "uvse_organization.kind"],
            name=op.f("fk_finance_loan_policy_branch"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["branch_organization_id", "foundation_organization_id"],
            ["uvse_organization.id", "uvse_organization.parent_id"],
            name=op.f("fk_finance_loan_policy_branch_foundation"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["foundation_organization_id", "foundation_organization_kind"],
            ["uvse_organization.id", "uvse_organization.kind"],
            name=op.f("fk_finance_loan_policy_foundation"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["created_audit_record_id"],
            ["uvse_audit_record.id"],
            name=op.f("fk_finance_loan_policy_created_audit"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["published_audit_record_id"],
            ["uvse_audit_record.id"],
            name=op.f("fk_finance_loan_policy_published_audit"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_uvse_finance_loan_product_policy")),
        sa.UniqueConstraint(
            "cbo_organization_id",
            "product_code",
            "version",
            name=op.f("uq_finance_loan_policy_product_version"),
        ),
        sa.UniqueConstraint(
            "id",
            "cbo_organization_id",
            "version",
            name=op.f("uq_finance_loan_policy_scope_version"),
        ),
    )
    op.create_index(
        "uq_finance_loan_policy_enabled_product",
        "uvse_finance_loan_product_policy",
        ["cbo_organization_id", "product_code"],
        unique=True,
        postgresql_where=sa.text("is_enabled"),
    )
    op.create_index(
        "ix_finance_loan_policy_catalogue",
        "uvse_finance_loan_product_policy",
        ["cbo_organization_id", "state", "product_code", "version"],
    )
    op.execute(
        """
        CREATE FUNCTION uvse_guard_finance_loan_product_policy_history()
        RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP IN ('DELETE', 'TRUNCATE') THEN
                RAISE EXCEPTION 'Loan product policy history must be retained'
                    USING ERRCODE = '23514';
            END IF;
            IF OLD.state = 'published'
               AND (to_jsonb(NEW) - 'is_enabled') IS DISTINCT FROM (to_jsonb(OLD) - 'is_enabled') THEN
                RAISE EXCEPTION 'Published loan product policy terms are immutable'
                    USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$
        """
    )
    op.execute(
        """
        CREATE TRIGGER uvse_finance_loan_product_policy_history
        BEFORE UPDATE OR DELETE ON uvse_finance_loan_product_policy
        FOR EACH ROW EXECUTE FUNCTION uvse_guard_finance_loan_product_policy_history()
        """
    )
    op.execute(
        """
        CREATE FUNCTION uvse_guard_finance_loan_product_policy_no_truncate()
        RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            RAISE EXCEPTION 'Loan product policy history must be retained'
                USING ERRCODE = '23514';
        END;
        $$
        """
    )
    op.execute(
        """
        CREATE TRIGGER uvse_finance_loan_product_policy_no_truncate
        BEFORE TRUNCATE ON uvse_finance_loan_product_policy
        FOR EACH STATEMENT EXECUTE FUNCTION uvse_guard_finance_loan_product_policy_no_truncate()
        """
    )


def downgrade() -> None:
    op.execute(
        """
        DO $$ BEGIN
            IF EXISTS (SELECT 1 FROM uvse_finance_loan_product_policy) THEN
                RAISE EXCEPTION 'Loan product policy history must be retained';
            END IF;
        END $$
        """
    )
    op.execute(
        "DROP TRIGGER uvse_finance_loan_product_policy_no_truncate "
        "ON uvse_finance_loan_product_policy"
    )
    op.execute(
        "DROP TRIGGER uvse_finance_loan_product_policy_history ON uvse_finance_loan_product_policy"
    )
    op.execute("DROP FUNCTION uvse_guard_finance_loan_product_policy_no_truncate()")
    op.execute("DROP FUNCTION uvse_guard_finance_loan_product_policy_history()")
    op.drop_index("ix_finance_loan_policy_catalogue", table_name="uvse_finance_loan_product_policy")
    op.drop_index(
        "uq_finance_loan_policy_enabled_product", table_name="uvse_finance_loan_product_policy"
    )
    op.drop_table("uvse_finance_loan_product_policy")
