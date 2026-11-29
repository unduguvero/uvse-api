"""Add version-bound loan applications and the one-active-loan invariant."""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0086_loan_applications"
down_revision: str | None = "0085_lending_product_policy"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "uvse_finance_loan_application",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("borrower_identity_id", sa.Uuid(), nullable=False),
        sa.Column("membership_id", sa.Uuid(), nullable=False),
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
        sa.Column("loan_product_policy_id", sa.Uuid(), nullable=False),
        sa.Column("product_code", sa.String(length=80), nullable=False),
        sa.Column("product_policy_version", sa.Integer(), nullable=False),
        sa.Column("requested_principal_minor", sa.BigInteger(), nullable=False),
        sa.Column("product_limit_minor", sa.BigInteger(), nullable=False),
        sa.Column("collateral_multiple", sa.Integer(), nullable=False),
        sa.Column("four_x_approved", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column(
            "same_branch_guarantor_allowed",
            sa.Boolean(),
            server_default=sa.text("false"),
            nullable=False,
        ),
        sa.Column("currency", sa.String(length=3), server_default="KES", nullable=False),
        sa.Column("terms_digest", sa.String(length=64), nullable=False),
        sa.Column("state", sa.String(length=24), server_default="draft", nullable=False),
        sa.Column("created_audit_record_id", sa.Uuid(), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.CheckConstraint(
            "cbo_organization_kind = 'cbo'", name=op.f("ck_uvse_finance_loan_application_cbo_kind")
        ),
        sa.CheckConstraint(
            "branch_organization_kind = 'branch'",
            name=op.f("ck_uvse_finance_loan_application_branch_kind"),
        ),
        sa.CheckConstraint(
            "foundation_organization_kind = 'foundation'",
            name=op.f("ck_uvse_finance_loan_application_foundation_kind"),
        ),
        sa.CheckConstraint(
            "product_code = lower(trim(product_code)) AND length(trim(product_code)) BETWEEN 1 AND 80",
            name=op.f("ck_uvse_finance_loan_application_product_code"),
        ),
        sa.CheckConstraint(
            "product_policy_version > 0",
            name=op.f("ck_uvse_finance_loan_application_product_policy_version"),
        ),
        sa.CheckConstraint(
            "requested_principal_minor > 0",
            name=op.f("ck_uvse_finance_loan_application_requested_principal"),
        ),
        sa.CheckConstraint(
            "product_limit_minor > 0", name=op.f("ck_uvse_finance_loan_application_product_limit")
        ),
        sa.CheckConstraint(
            "requested_principal_minor <= product_limit_minor",
            name=op.f("ck_uvse_finance_loan_application_product_limit_bound"),
        ),
        sa.CheckConstraint(
            "currency = 'KES'", name=op.f("ck_uvse_finance_loan_application_currency")
        ),
        sa.CheckConstraint(
            "collateral_multiple IN (3,4)",
            name=op.f("ck_uvse_finance_loan_application_collateral_multiple"),
        ),
        sa.CheckConstraint(
            "collateral_multiple = 3 OR four_x_approved = true",
            name=op.f("ck_uvse_finance_loan_application_four_x_approval"),
        ),
        sa.CheckConstraint(
            "state IN ('draft','security_pending','review_pending','approved','rejected','cancelled','expired')",
            name=op.f("ck_uvse_finance_loan_application_state"),
        ),
        sa.CheckConstraint(
            "terms_digest ~ '^[a-f0-9]{64}$'",
            name=op.f("ck_uvse_finance_loan_application_terms_digest"),
        ),
        sa.ForeignKeyConstraint(
            ["membership_id", "borrower_identity_id"],
            ["uvse_membership.id", "uvse_membership.user_id"],
            name=op.f("fk_finance_loan_application_borrower_membership"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["membership_id", "cbo_organization_id"],
            ["uvse_membership.id", "uvse_membership.cbo_id"],
            name=op.f("fk_finance_loan_application_membership_cbo"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["cbo_organization_id", "cbo_organization_kind"],
            ["uvse_organization.id", "uvse_organization.kind"],
            name=op.f("fk_finance_loan_application_cbo"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["cbo_organization_id", "branch_organization_id"],
            ["uvse_organization.id", "uvse_organization.parent_id"],
            name=op.f("fk_finance_loan_application_cbo_branch"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["branch_organization_id", "branch_organization_kind"],
            ["uvse_organization.id", "uvse_organization.kind"],
            name=op.f("fk_finance_loan_application_branch"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["branch_organization_id", "foundation_organization_id"],
            ["uvse_organization.id", "uvse_organization.parent_id"],
            name=op.f("fk_finance_loan_application_branch_foundation"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["foundation_organization_id", "foundation_organization_kind"],
            ["uvse_organization.id", "uvse_organization.kind"],
            name=op.f("fk_finance_loan_application_foundation"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["loan_product_policy_id", "cbo_organization_id", "product_policy_version"],
            [
                "uvse_finance_loan_product_policy.id",
                "uvse_finance_loan_product_policy.cbo_organization_id",
                "uvse_finance_loan_product_policy.version",
            ],
            name=op.f("fk_finance_loan_application_policy_version"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["created_audit_record_id"],
            ["uvse_audit_record.id"],
            name=op.f("fk_finance_loan_application_created_audit"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_uvse_finance_loan_application")),
        sa.UniqueConstraint(
            "id",
            "borrower_identity_id",
            "membership_id",
            "cbo_organization_id",
            "branch_organization_id",
            "foundation_organization_id",
            "loan_product_policy_id",
            "product_policy_version",
            "terms_digest",
            name=op.f("uq_finance_loan_application_loan_binding"),
        ),
    )
    op.create_index(
        "ix_finance_loan_application_borrower_state",
        "uvse_finance_loan_application",
        ["borrower_identity_id", "state", "created_at"],
    )
    op.create_index(
        "ix_finance_loan_application_cbo_state",
        "uvse_finance_loan_application",
        ["cbo_organization_id", "state", "created_at"],
    )
    op.create_table(
        "uvse_finance_loan",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("loan_application_id", sa.Uuid(), nullable=False),
        sa.Column("borrower_identity_id", sa.Uuid(), nullable=False),
        sa.Column("membership_id", sa.Uuid(), nullable=False),
        sa.Column("cbo_organization_id", sa.Uuid(), nullable=False),
        sa.Column("branch_organization_id", sa.Uuid(), nullable=False),
        sa.Column("foundation_organization_id", sa.Uuid(), nullable=False),
        sa.Column("loan_product_policy_id", sa.Uuid(), nullable=False),
        sa.Column("product_policy_version", sa.Integer(), nullable=False),
        sa.Column("terms_digest", sa.String(length=64), nullable=False),
        sa.Column("principal_minor", sa.BigInteger(), nullable=False),
        sa.Column("currency", sa.String(length=3), server_default="KES", nullable=False),
        sa.Column("state", sa.String(length=24), server_default="approved", nullable=False),
        sa.Column("created_audit_record_id", sa.Uuid(), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.Column("closed_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint("principal_minor > 0", name=op.f("ck_uvse_finance_loan_principal")),
        sa.CheckConstraint("currency = 'KES'", name=op.f("ck_uvse_finance_loan_currency")),
        sa.CheckConstraint(
            "state IN ('approved','disbursing','active','arrears','defaulted','restructured','written_off','closed','cancelled')",
            name=op.f("ck_uvse_finance_loan_state"),
        ),
        sa.CheckConstraint(
            "(state = 'closed' AND closed_at IS NOT NULL) OR (state <> 'closed' AND closed_at IS NULL)",
            name=op.f("ck_uvse_finance_loan_closed_at"),
        ),
        sa.CheckConstraint(
            "terms_digest ~ '^[a-f0-9]{64}$'", name=op.f("ck_uvse_finance_loan_terms_digest")
        ),
        sa.ForeignKeyConstraint(
            [
                "loan_application_id",
                "borrower_identity_id",
                "membership_id",
                "cbo_organization_id",
                "branch_organization_id",
                "foundation_organization_id",
                "loan_product_policy_id",
                "product_policy_version",
                "terms_digest",
            ],
            [
                "uvse_finance_loan_application.id",
                "uvse_finance_loan_application.borrower_identity_id",
                "uvse_finance_loan_application.membership_id",
                "uvse_finance_loan_application.cbo_organization_id",
                "uvse_finance_loan_application.branch_organization_id",
                "uvse_finance_loan_application.foundation_organization_id",
                "uvse_finance_loan_application.loan_product_policy_id",
                "uvse_finance_loan_application.product_policy_version",
                "uvse_finance_loan_application.terms_digest",
            ],
            name=op.f("fk_finance_loan_application_binding"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["created_audit_record_id"],
            ["uvse_audit_record.id"],
            name=op.f("fk_finance_loan_created_audit"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_uvse_finance_loan")),
        sa.UniqueConstraint("loan_application_id", name=op.f("uq_finance_loan_application")),
        sa.UniqueConstraint("id", "borrower_identity_id", name=op.f("uq_finance_loan_id_borrower")),
    )
    op.create_index(
        "uq_finance_loan_one_active_per_borrower",
        "uvse_finance_loan",
        ["borrower_identity_id"],
        unique=True,
        postgresql_where=sa.text(
            "state IN ('approved','disbursing','active','arrears','defaulted','restructured','written_off')"
        ),
    )
    op.create_index(
        "ix_finance_loan_cbo_state",
        "uvse_finance_loan",
        ["cbo_organization_id", "state", "created_at"],
    )
    op.execute(
        """
        CREATE FUNCTION uvse_validate_finance_loan_application_product()
        RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF NEW.state <> 'draft' THEN
                RAISE EXCEPTION 'Loan applications must begin as drafts'
                    USING ERRCODE = '23514';
            END IF;
            PERFORM 1 FROM uvse_identity
            WHERE id = NEW.borrower_identity_id
            FOR UPDATE;
            IF EXISTS (
                SELECT 1 FROM uvse_finance_loan loan
                WHERE loan.borrower_identity_id = NEW.borrower_identity_id
                  AND loan.state IN ('approved','disbursing','active','arrears','defaulted',
                                     'restructured','written_off')
            ) THEN
                RAISE EXCEPTION 'Borrower already has an active loan'
                    USING ERRCODE = '23514';
            END IF;
            PERFORM 1 FROM uvse_finance_loan_product_policy policy
                WHERE policy.id = NEW.loan_product_policy_id
                  AND policy.cbo_organization_id = NEW.cbo_organization_id
                  AND policy.branch_organization_id = NEW.branch_organization_id
                  AND policy.foundation_organization_id = NEW.foundation_organization_id
                  AND policy.product_code = NEW.product_code
                  AND policy.version = NEW.product_policy_version
                  AND policy.product_limit_minor = NEW.product_limit_minor
                  AND policy.collateral_multiple = NEW.collateral_multiple
                  AND policy.four_x_approved = NEW.four_x_approved
                  AND policy.same_branch_guarantor_allowed = NEW.same_branch_guarantor_allowed
                  AND policy.terms_digest = NEW.terms_digest
                  AND policy.state = 'published'
                  AND policy.is_enabled = true
                FOR SHARE;
            IF NOT FOUND THEN
                RAISE EXCEPTION 'Loan application requires the exact enabled product version'
                    USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$
        """
    )
    op.execute(
        """
        CREATE TRIGGER uvse_finance_loan_application_product
        BEFORE INSERT ON uvse_finance_loan_application
        FOR EACH ROW EXECUTE FUNCTION uvse_validate_finance_loan_application_product()
        """
    )
    op.execute(
        """
        CREATE FUNCTION uvse_guard_finance_loan_history()
        RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP = 'DELETE' THEN
                RAISE EXCEPTION 'Loan application and loan history must be retained'
                    USING ERRCODE = '23514';
            END IF;
            IF TG_TABLE_NAME = 'uvse_finance_loan_application'
               AND (to_jsonb(NEW) - 'state') IS DISTINCT FROM (to_jsonb(OLD) - 'state') THEN
                RAISE EXCEPTION 'Loan application terms and ownership are immutable'
                    USING ERRCODE = '23514';
            END IF;
            IF TG_TABLE_NAME = 'uvse_finance_loan'
               AND (to_jsonb(NEW) - 'state' - 'closed_at') IS DISTINCT FROM
                   (to_jsonb(OLD) - 'state' - 'closed_at') THEN
                RAISE EXCEPTION 'Loan terms and ownership are immutable'
                    USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$
        """
    )
    op.execute(
        """
        CREATE TRIGGER uvse_finance_loan_application_history
        BEFORE UPDATE OR DELETE ON uvse_finance_loan_application
        FOR EACH ROW EXECUTE FUNCTION uvse_guard_finance_loan_history()
        """
    )
    op.execute(
        """
        CREATE TRIGGER uvse_finance_loan_history
        BEFORE UPDATE OR DELETE ON uvse_finance_loan
        FOR EACH ROW EXECUTE FUNCTION uvse_guard_finance_loan_history()
        """
    )
    op.execute(
        """
        CREATE FUNCTION uvse_guard_finance_loan_no_truncate()
        RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            RAISE EXCEPTION 'Loan application and loan history must be retained'
                USING ERRCODE = '23514';
        END;
        $$
        """
    )
    op.execute(
        """
        CREATE TRIGGER uvse_finance_loan_application_no_truncate
        BEFORE TRUNCATE ON uvse_finance_loan_application
        FOR EACH STATEMENT EXECUTE FUNCTION uvse_guard_finance_loan_no_truncate()
        """
    )
    op.execute(
        """
        CREATE TRIGGER uvse_finance_loan_no_truncate
        BEFORE TRUNCATE ON uvse_finance_loan
        FOR EACH STATEMENT EXECUTE FUNCTION uvse_guard_finance_loan_no_truncate()
        """
    )
    op.execute(
        """
        CREATE FUNCTION uvse_require_approved_finance_loan_application()
        RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF NOT EXISTS (
                SELECT 1 FROM uvse_finance_loan_application application
                WHERE application.id = NEW.loan_application_id
                  AND application.borrower_identity_id = NEW.borrower_identity_id
                  AND application.membership_id = NEW.membership_id
                  AND application.cbo_organization_id = NEW.cbo_organization_id
                  AND application.branch_organization_id = NEW.branch_organization_id
                  AND application.foundation_organization_id = NEW.foundation_organization_id
                  AND application.loan_product_policy_id = NEW.loan_product_policy_id
                  AND application.product_policy_version = NEW.product_policy_version
                  AND application.terms_digest = NEW.terms_digest
                  AND application.requested_principal_minor = NEW.principal_minor
                  AND application.state = 'approved'
            ) THEN
                RAISE EXCEPTION 'Loan requires an exactly bound approved application'
                    USING ERRCODE = '23514';
            END IF;
            PERFORM 1 FROM uvse_identity
            WHERE id = NEW.borrower_identity_id
            FOR UPDATE;
            RETURN NEW;
        END;
        $$
        """
    )
    op.execute(
        """
        CREATE TRIGGER uvse_finance_loan_approved_application
        BEFORE INSERT ON uvse_finance_loan
        FOR EACH ROW EXECUTE FUNCTION uvse_require_approved_finance_loan_application()
        """
    )


def downgrade() -> None:
    op.execute(
        """
        DO $$ BEGIN
            IF EXISTS (SELECT 1 FROM uvse_finance_loan)
               OR EXISTS (SELECT 1 FROM uvse_finance_loan_application) THEN
                RAISE EXCEPTION 'Loan application and loan history must be retained';
            END IF;
        END $$
        """
    )
    op.execute("DROP TRIGGER uvse_finance_loan_approved_application ON uvse_finance_loan")
    op.execute("DROP FUNCTION uvse_require_approved_finance_loan_application()")
    op.execute(
        "DROP TRIGGER uvse_finance_loan_application_product ON uvse_finance_loan_application"
    )
    op.execute("DROP FUNCTION uvse_validate_finance_loan_application_product()")
    op.execute("DROP TRIGGER uvse_finance_loan_no_truncate ON uvse_finance_loan")
    op.execute(
        "DROP TRIGGER uvse_finance_loan_application_no_truncate ON uvse_finance_loan_application"
    )
    op.execute("DROP FUNCTION uvse_guard_finance_loan_no_truncate()")
    op.execute("DROP TRIGGER uvse_finance_loan_history ON uvse_finance_loan")
    op.execute(
        "DROP TRIGGER uvse_finance_loan_application_history ON uvse_finance_loan_application"
    )
    op.execute("DROP FUNCTION uvse_guard_finance_loan_history()")
    op.drop_index("ix_finance_loan_cbo_state", table_name="uvse_finance_loan")
    op.drop_index("uq_finance_loan_one_active_per_borrower", table_name="uvse_finance_loan")
    op.drop_table("uvse_finance_loan")
    op.drop_index(
        "ix_finance_loan_application_cbo_state", table_name="uvse_finance_loan_application"
    )
    op.drop_index(
        "ix_finance_loan_application_borrower_state", table_name="uvse_finance_loan_application"
    )
    op.drop_table("uvse_finance_loan_application")
