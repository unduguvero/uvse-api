"""Add Branch-scoped versioned Finance eligibility policy records.

Revision ID: 0064_finance_eligibility_policy
Revises: 0063_foundation_wallets
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0064_finance_eligibility_policy"
down_revision: str | None = "0063_foundation_wallets"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "uvse_finance_eligibility_policy",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("branch_organization_id", sa.Uuid(), nullable=False),
        sa.Column(
            "branch_organization_kind",
            sa.String(length=16),
            server_default="branch",
            nullable=False,
        ),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("state", sa.String(length=16), server_default="draft", nullable=False),
        sa.Column("kyc_required", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column(
            "activation_fee_required",
            sa.Boolean(),
            server_default=sa.text("false"),
            nullable=False,
        ),
        sa.Column("grace_period_seconds", sa.BigInteger(), nullable=False),
        sa.Column("notice_effective_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_by", sa.Uuid(), nullable=False),
        sa.Column("created_audit_record_id", sa.Uuid(), nullable=False),
        sa.Column("published_audit_record_id", sa.Uuid(), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column("published_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("effective_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "branch_organization_kind = 'branch'",
            name=op.f("ck_uvse_finance_eligibility_policy_branch_kind"),
        ),
        sa.CheckConstraint("version > 0", name=op.f("ck_uvse_finance_eligibility_policy_version")),
        sa.CheckConstraint(
            "state IN ('draft','published')",
            name=op.f("ck_uvse_finance_eligibility_policy_state"),
        ),
        sa.CheckConstraint(
            "grace_period_seconds >= 0",
            name=op.f("ck_uvse_finance_eligibility_policy_grace_period"),
        ),
        sa.CheckConstraint(
            "(kyc_required OR activation_fee_required) = (notice_effective_at IS NOT NULL)",
            name=op.f("ck_uvse_finance_eligibility_policy_notice_required"),
        ),
        sa.CheckConstraint(
            "(state = 'draft' AND published_at IS NULL AND effective_at IS NULL AND published_audit_record_id IS NULL) OR "
            "(state = 'published' AND published_at IS NOT NULL AND effective_at IS NOT NULL AND published_audit_record_id IS NOT NULL)",
            name=op.f("ck_uvse_finance_eligibility_policy_publication"),
        ),
        sa.CheckConstraint(
            "state = 'draft' OR (effective_at >= published_at AND ("
            "(kyc_required OR activation_fee_required) AND "
            "effective_at >= notice_effective_at + make_interval(secs => grace_period_seconds::double precision) "
            "OR NOT (kyc_required OR activation_fee_required)))",
            name=op.f("ck_uvse_finance_eligibility_policy_effective_schedule"),
        ),
        sa.ForeignKeyConstraint(
            ["branch_organization_id", "branch_organization_kind"],
            ["uvse_organization.id", "uvse_organization.kind"],
            name=op.f("fk_finance_eligibility_policy_branch"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["created_by"],
            ["uvse_identity.id"],
            name=op.f("fk_finance_eligibility_policy_creator"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["created_audit_record_id"],
            ["uvse_audit_record.id"],
            name=op.f("fk_finance_eligibility_policy_created_audit"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["published_audit_record_id"],
            ["uvse_audit_record.id"],
            name=op.f("fk_finance_eligibility_policy_published_audit"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_uvse_finance_eligibility_policy")),
        sa.UniqueConstraint(
            "branch_organization_id",
            "version",
            name=op.f("uq_finance_eligibility_policy_branch_version"),
        ),
    )
    op.create_index(
        "ix_finance_eligibility_policy_effective",
        "uvse_finance_eligibility_policy",
        ["branch_organization_id", "state", "effective_at"],
    )
    op.execute(
        """CREATE FUNCTION uvse_reject_published_finance_eligibility_policy_mutation()
        RETURNS trigger AS $$
        BEGIN
            IF TG_OP = 'TRUNCATE' THEN
                RAISE EXCEPTION 'published finance eligibility policy is immutable'
                  USING ERRCODE = '55000';
            END IF;
            IF TG_OP = 'DELETE' AND OLD.state = 'published' OR
               TG_OP = 'UPDATE' AND OLD.state = 'published' THEN
                RAISE EXCEPTION 'published finance eligibility policy is immutable'
                  USING ERRCODE = '55000';
            END IF;
            IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql"""
    )
    op.execute(
        "CREATE TRIGGER uvse_finance_eligibility_policy_immutable "
        "BEFORE UPDATE OR DELETE ON uvse_finance_eligibility_policy "
        "FOR EACH ROW EXECUTE FUNCTION uvse_reject_published_finance_eligibility_policy_mutation()"
    )
    op.execute(
        "CREATE TRIGGER uvse_finance_eligibility_policy_no_truncate "
        "BEFORE TRUNCATE ON uvse_finance_eligibility_policy "
        "FOR EACH STATEMENT EXECUTE FUNCTION uvse_reject_published_finance_eligibility_policy_mutation()"
    )


def downgrade() -> None:
    op.execute(
        """DO $$ BEGIN
          IF EXISTS (SELECT 1 FROM uvse_finance_eligibility_policy) THEN
            RAISE EXCEPTION 'Finance eligibility policy history must be retained'
              USING ERRCODE = '23514';
          END IF;
        END $$"""
    )
    op.execute(
        "DROP TRIGGER uvse_finance_eligibility_policy_no_truncate "
        "ON uvse_finance_eligibility_policy"
    )
    op.execute(
        "DROP TRIGGER uvse_finance_eligibility_policy_immutable ON uvse_finance_eligibility_policy"
    )
    op.execute("DROP FUNCTION uvse_reject_published_finance_eligibility_policy_mutation()")
    op.drop_index(
        "ix_finance_eligibility_policy_effective", table_name="uvse_finance_eligibility_policy"
    )
    op.drop_table("uvse_finance_eligibility_policy")
