"""Retain immutable per-member Finance requirement and notice snapshots.

Revision ID: 0066_fin_elig_snapshot
Revises: 0065_approval_policy_ttl
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0066_fin_elig_snapshot"
down_revision: str | None = "0065_approval_policy_ttl"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_unique_constraint(
        op.f("uq_finance_eligibility_policy_id_branch"),
        "uvse_finance_eligibility_policy",
        ["id", "branch_organization_id"],
    )
    op.create_unique_constraint(
        op.f("uq_membership_id_cbo"),
        "uvse_membership",
        ["id", "cbo_id"],
    )
    op.create_table(
        "uvse_finance_eligibility_member_snapshot",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("policy_id", sa.Uuid(), nullable=False),
        sa.Column("branch_organization_id", sa.Uuid(), nullable=False),
        sa.Column(
            "branch_organization_kind",
            sa.String(length=16),
            server_default="branch",
            nullable=False,
        ),
        sa.Column("membership_id", sa.Uuid(), nullable=False),
        sa.Column("member_user_id", sa.Uuid(), nullable=False),
        sa.Column("cbo_organization_id", sa.Uuid(), nullable=False),
        sa.Column("kyc_required", sa.Boolean(), nullable=False),
        sa.Column("activation_fee_required", sa.Boolean(), nullable=False),
        sa.Column("grace_period_seconds", sa.BigInteger(), nullable=False),
        sa.Column("notice_effective_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("effective_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("notified_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("notification_inbox_item_id", sa.Uuid(), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.CheckConstraint(
            "branch_organization_kind = 'branch'",
            name=op.f("ck_uvse_finance_eligibility_member_snapshot_branch_kind"),
        ),
        sa.CheckConstraint(
            "grace_period_seconds >= 0",
            name=op.f("ck_uvse_finance_eligibility_member_snapshot_grace_period"),
        ),
        sa.CheckConstraint(
            "(kyc_required OR activation_fee_required) = (notice_effective_at IS NOT NULL)",
            name=op.f("ck_uvse_finance_eligibility_member_snapshot_notice_schedule"),
        ),
        sa.CheckConstraint(
            "(kyc_required OR activation_fee_required) = (notification_inbox_item_id IS NOT NULL)",
            name=op.f("ck_uvse_finance_eligibility_member_snapshot_notice_evidence"),
        ),
        sa.CheckConstraint(
            "(notification_inbox_item_id IS NULL) = (notified_at IS NULL)",
            name=op.f("ck_uvse_finance_eligibility_member_snapshot_notified_time"),
        ),
        sa.ForeignKeyConstraint(
            ["policy_id", "branch_organization_id"],
            [
                "uvse_finance_eligibility_policy.id",
                "uvse_finance_eligibility_policy.branch_organization_id",
            ],
            name=op.f("fk_finance_eligibility_member_snapshot_policy_branch"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["branch_organization_id", "branch_organization_kind"],
            ["uvse_organization.id", "uvse_organization.kind"],
            name=op.f("fk_finance_eligibility_member_snapshot_branch"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["membership_id", "member_user_id"],
            ["uvse_membership.id", "uvse_membership.user_id"],
            name=op.f("fk_finance_eligibility_member_snapshot_membership"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["membership_id", "cbo_organization_id"],
            ["uvse_membership.id", "uvse_membership.cbo_id"],
            name=op.f("fk_finance_eligibility_member_snapshot_membership_cbo"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["cbo_organization_id", "branch_organization_id"],
            ["uvse_organization.id", "uvse_organization.parent_id"],
            name=op.f("fk_finance_eligibility_member_snapshot_cbo_branch"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["notification_inbox_item_id"],
            ["uvse_notification_inbox.id"],
            name=op.f("fk_finance_eligibility_member_snapshot_notice"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_uvse_finance_eligibility_member_snapshot")),
        sa.UniqueConstraint(
            "policy_id",
            "member_user_id",
            name=op.f("uq_finance_eligibility_member_snapshot_member"),
        ),
    )
    op.create_index(
        "ix_finance_eligibility_member_snapshot_branch_member_effective",
        "uvse_finance_eligibility_member_snapshot",
        ["branch_organization_id", "member_user_id", "effective_at"],
    )
    op.execute(
        """CREATE FUNCTION uvse_reject_finance_eligibility_member_snapshot_mutation()
        RETURNS trigger AS $$
        BEGIN
            RAISE EXCEPTION 'Finance eligibility member requirement snapshots are immutable'
              USING ERRCODE = '55000';
        END;
        $$ LANGUAGE plpgsql"""
    )
    op.execute(
        "CREATE TRIGGER uvse_finance_eligibility_member_snapshot_immutable "
        "BEFORE UPDATE OR DELETE ON uvse_finance_eligibility_member_snapshot "
        "FOR EACH ROW EXECUTE FUNCTION uvse_reject_finance_eligibility_member_snapshot_mutation()"
    )
    op.execute(
        "CREATE TRIGGER uvse_finance_eligibility_member_snapshot_no_truncate "
        "BEFORE TRUNCATE ON uvse_finance_eligibility_member_snapshot "
        "FOR EACH STATEMENT EXECUTE FUNCTION uvse_reject_finance_eligibility_member_snapshot_mutation()"
    )


def downgrade() -> None:
    op.execute(
        """DO $$ BEGIN
          IF EXISTS (SELECT 1 FROM uvse_finance_eligibility_member_snapshot) THEN
            RAISE EXCEPTION 'Finance eligibility member requirement snapshots must be retained'
              USING ERRCODE = '23514';
          END IF;
        END $$"""
    )
    op.execute(
        "DROP TRIGGER uvse_finance_eligibility_member_snapshot_no_truncate "
        "ON uvse_finance_eligibility_member_snapshot"
    )
    op.execute(
        "DROP TRIGGER uvse_finance_eligibility_member_snapshot_immutable "
        "ON uvse_finance_eligibility_member_snapshot"
    )
    op.execute("DROP FUNCTION uvse_reject_finance_eligibility_member_snapshot_mutation()")
    op.drop_index(
        "ix_finance_eligibility_member_snapshot_branch_member_effective",
        table_name="uvse_finance_eligibility_member_snapshot",
    )
    op.drop_table("uvse_finance_eligibility_member_snapshot")
    op.drop_constraint(
        op.f("uq_finance_eligibility_policy_id_branch"),
        "uvse_finance_eligibility_policy",
        type_="unique",
    )
    op.drop_constraint(
        op.f("uq_membership_id_cbo"),
        "uvse_membership",
        type_="unique",
    )
