"""Persist activation-fee installments and auditable final allocation.

Revision ID: 0067_fin_activation_fee
Revises: 0066_fin_elig_snapshot
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0067_fin_activation_fee"
down_revision: str | None = "0066_fin_elig_snapshot"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

ACTIVATION_FEE_MINOR = 60_000


def upgrade() -> None:
    op.create_table(
        "uvse_finance_activation_fee",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("eligibility_policy_id", sa.Uuid(), nullable=False),
        sa.Column("membership_id", sa.Uuid(), nullable=False),
        sa.Column("member_user_id", sa.Uuid(), nullable=False),
        sa.Column("cbo_organization_id", sa.Uuid(), nullable=False),
        sa.Column("branch_organization_id", sa.Uuid(), nullable=False),
        sa.Column(
            "branch_organization_kind",
            sa.String(length=16),
            server_default="branch",
            nullable=False,
        ),
        sa.Column("funded_minor", sa.BigInteger(), server_default="0", nullable=False),
        sa.Column("allocation_journal_batch_id", sa.Uuid(), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("version", sa.Integer(), server_default="1", nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.CheckConstraint(
            "branch_organization_kind = 'branch'",
            name=op.f("ck_uvse_finance_activation_fee_branch_kind"),
        ),
        sa.CheckConstraint(
            f"funded_minor BETWEEN 0 AND {ACTIVATION_FEE_MINOR}",
            name=op.f("ck_uvse_finance_activation_fee_funded"),
        ),
        sa.CheckConstraint(
            f"(funded_minor = {ACTIVATION_FEE_MINOR}) = "
            "(completed_at IS NOT NULL AND allocation_journal_batch_id IS NOT NULL)",
            name=op.f("ck_uvse_finance_activation_fee_completion"),
        ),
        sa.CheckConstraint("version > 0", name=op.f("ck_uvse_finance_activation_fee_version")),
        sa.ForeignKeyConstraint(
            ["eligibility_policy_id", "branch_organization_id"],
            [
                "uvse_finance_eligibility_policy.id",
                "uvse_finance_eligibility_policy.branch_organization_id",
            ],
            name=op.f("fk_finance_activation_fee_policy_branch"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["membership_id", "member_user_id"],
            ["uvse_membership.id", "uvse_membership.user_id"],
            name=op.f("fk_finance_activation_fee_membership"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["membership_id", "cbo_organization_id"],
            ["uvse_membership.id", "uvse_membership.cbo_id"],
            name=op.f("fk_finance_activation_fee_membership_cbo"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["cbo_organization_id", "branch_organization_id"],
            ["uvse_organization.id", "uvse_organization.parent_id"],
            name=op.f("fk_finance_activation_fee_cbo_branch"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["branch_organization_id", "branch_organization_kind"],
            ["uvse_organization.id", "uvse_organization.kind"],
            name=op.f("fk_finance_activation_fee_branch"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["allocation_journal_batch_id"],
            ["uvse_finance_journal_batch.id"],
            name=op.f("fk_finance_activation_fee_allocation_batch"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_uvse_finance_activation_fee")),
        sa.UniqueConstraint("membership_id", name=op.f("uq_finance_activation_fee_membership")),
        sa.UniqueConstraint(
            "id", "member_user_id", name=op.f("uq_finance_activation_fee_id_member")
        ),
    )
    op.create_index(
        "ix_finance_activation_fee_branch_member",
        "uvse_finance_activation_fee",
        ["branch_organization_id", "member_user_id"],
    )
    op.create_unique_constraint(
        op.f("uq_finance_wallet_id_identity"),
        "uvse_finance_wallet",
        ["id", "identity_id"],
    )
    op.create_table(
        "uvse_finance_activation_fee_payment",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("activation_fee_id", sa.Uuid(), nullable=False),
        sa.Column("payer_identity_id", sa.Uuid(), nullable=False),
        sa.Column("source_wallet_id", sa.Uuid(), nullable=False),
        sa.Column("journal_batch_id", sa.Uuid(), nullable=False),
        sa.Column("audit_record_id", sa.Uuid(), nullable=False),
        sa.Column("amount_minor", sa.BigInteger(), nullable=False),
        sa.Column("currency", sa.String(length=3), server_default="KES", nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.CheckConstraint(
            "amount_minor > 0", name=op.f("ck_uvse_finance_activation_fee_payment_amount")
        ),
        sa.CheckConstraint(
            "currency = 'KES'", name=op.f("ck_uvse_finance_activation_fee_payment_currency")
        ),
        sa.ForeignKeyConstraint(
            ["activation_fee_id", "payer_identity_id"],
            ["uvse_finance_activation_fee.id", "uvse_finance_activation_fee.member_user_id"],
            name=op.f("fk_finance_activation_fee_payment_payer"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["source_wallet_id", "payer_identity_id"],
            ["uvse_finance_wallet.id", "uvse_finance_wallet.identity_id"],
            name=op.f("fk_finance_activation_fee_payment_wallet"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["journal_batch_id"],
            ["uvse_finance_journal_batch.id"],
            name=op.f("fk_finance_activation_fee_payment_batch"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["audit_record_id"],
            ["uvse_audit_record.id"],
            name=op.f("fk_finance_activation_fee_payment_audit"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_uvse_finance_activation_fee_payment")),
        sa.UniqueConstraint(
            "activation_fee_id",
            "journal_batch_id",
            name=op.f("uq_finance_activation_fee_payment_batch"),
        ),
    )
    op.create_index(
        "ix_finance_activation_fee_payment_fee_created",
        "uvse_finance_activation_fee_payment",
        ["activation_fee_id", "created_at", "id"],
    )
    op.execute(
        """CREATE FUNCTION uvse_guard_finance_activation_fee_update()
        RETURNS trigger AS $$
        BEGIN
            IF NEW.membership_id <> OLD.membership_id
              OR NEW.eligibility_policy_id <> OLD.eligibility_policy_id
              OR NEW.member_user_id <> OLD.member_user_id
              OR NEW.cbo_organization_id <> OLD.cbo_organization_id
              OR NEW.branch_organization_id <> OLD.branch_organization_id
              OR NEW.branch_organization_kind <> OLD.branch_organization_kind
              OR NEW.created_at <> OLD.created_at
              OR OLD.funded_minor >= 60000
              OR NEW.funded_minor <= OLD.funded_minor
              OR NEW.funded_minor > 60000
              OR NEW.version <> OLD.version + 1 THEN
                RAISE EXCEPTION 'Finance activation fee state must advance monotonically'
                  USING ERRCODE = '55000';
            END IF;
            IF NEW.funded_minor = 60000 THEN
                IF NEW.completed_at IS NULL OR NEW.allocation_journal_batch_id IS NULL THEN
                    RAISE EXCEPTION 'Completed activation fee requires allocation evidence'
                      USING ERRCODE = '23514';
                END IF;
            ELSIF NEW.completed_at IS NOT NULL OR NEW.allocation_journal_batch_id IS NOT NULL THEN
                RAISE EXCEPTION 'Partial activation fee cannot have allocation evidence'
                  USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql"""
    )
    op.execute(
        "CREATE TRIGGER uvse_finance_activation_fee_advance "
        "BEFORE UPDATE ON uvse_finance_activation_fee "
        "FOR EACH ROW EXECUTE FUNCTION uvse_guard_finance_activation_fee_update()"
    )
    op.execute(
        """CREATE FUNCTION uvse_reject_finance_activation_fee_history_mutation()
        RETURNS trigger AS $$
        BEGIN
            RAISE EXCEPTION 'Finance activation fee history must be retained'
              USING ERRCODE = '55000';
        END;
        $$ LANGUAGE plpgsql"""
    )
    op.execute(
        "CREATE TRIGGER uvse_finance_activation_fee_no_delete "
        "BEFORE DELETE OR TRUNCATE ON uvse_finance_activation_fee "
        "FOR EACH STATEMENT EXECUTE FUNCTION uvse_reject_finance_activation_fee_history_mutation()"
    )
    op.execute(
        "CREATE TRIGGER uvse_finance_activation_fee_payment_immutable "
        "BEFORE UPDATE OR DELETE ON uvse_finance_activation_fee_payment "
        "FOR EACH ROW EXECUTE FUNCTION uvse_reject_finance_activation_fee_history_mutation()"
    )
    op.execute(
        "CREATE TRIGGER uvse_finance_activation_fee_payment_no_truncate "
        "BEFORE TRUNCATE ON uvse_finance_activation_fee_payment "
        "FOR EACH STATEMENT EXECUTE FUNCTION uvse_reject_finance_activation_fee_history_mutation()"
    )


def downgrade() -> None:
    op.execute(
        """DO $$ BEGIN
          IF EXISTS (SELECT 1 FROM uvse_finance_activation_fee_payment)
             OR EXISTS (SELECT 1 FROM uvse_finance_activation_fee) THEN
            RAISE EXCEPTION 'Activation fee financial history must be retained'
              USING ERRCODE = '23514';
          END IF;
        END $$"""
    )
    op.execute(
        "DROP TRIGGER uvse_finance_activation_fee_payment_no_truncate "
        "ON uvse_finance_activation_fee_payment"
    )
    op.execute(
        "DROP TRIGGER uvse_finance_activation_fee_payment_immutable "
        "ON uvse_finance_activation_fee_payment"
    )
    op.execute("DROP TRIGGER uvse_finance_activation_fee_no_delete ON uvse_finance_activation_fee")
    op.execute("DROP TRIGGER uvse_finance_activation_fee_advance ON uvse_finance_activation_fee")
    op.execute("DROP FUNCTION uvse_reject_finance_activation_fee_history_mutation()")
    op.execute("DROP FUNCTION uvse_guard_finance_activation_fee_update()")
    op.drop_index(
        "ix_finance_activation_fee_payment_fee_created",
        table_name="uvse_finance_activation_fee_payment",
    )
    op.drop_table("uvse_finance_activation_fee_payment")
    op.drop_index(
        "ix_finance_activation_fee_branch_member", table_name="uvse_finance_activation_fee"
    )
    op.drop_table("uvse_finance_activation_fee")
    op.drop_constraint(
        op.f("uq_finance_wallet_id_identity"),
        "uvse_finance_wallet",
        type_="unique",
    )
