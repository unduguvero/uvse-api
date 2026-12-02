"""Retain exact Group rotation penalty assessments without debiting wallets."""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0092_group_penalty_assessment"
down_revision: str | None = "0091_cbo_subscription_overdue"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TABLE = "uvse_finance_group_penalty_assessment"


def upgrade() -> None:
    op.create_table(
        "uvse_finance_group_penalty_assessment",
        sa.Column("cycle_participation_id", sa.Uuid(), nullable=False),
        sa.Column("member_id", sa.Uuid(), nullable=False),
        sa.Column("group_id", sa.Uuid(), nullable=False),
        sa.Column("currency", sa.String(length=3), nullable=False),
        sa.Column("amount_minor", sa.BigInteger(), nullable=False),
        sa.Column("outstanding_at_due_minor", sa.BigInteger(), nullable=False),
        sa.Column("policy_version", sa.Integer(), nullable=False),
        sa.Column("due_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("assessed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("audit_record_id", sa.Uuid(), nullable=False),
        sa.CheckConstraint(
            "currency = 'KES'", name=op.f("ck_uvse_finance_group_penalty_assessment_currency")
        ),
        sa.CheckConstraint(
            "amount_minor > 0", name=op.f("ck_uvse_finance_group_penalty_assessment_amount")
        ),
        sa.CheckConstraint(
            "assessed_at > due_at",
            name=op.f("ck_uvse_finance_group_penalty_assessment_assessed_after_due"),
        ),
        sa.CheckConstraint(
            "outstanding_at_due_minor > 0",
            name=op.f("ck_uvse_finance_group_penalty_assessment_outstanding"),
        ),
        sa.CheckConstraint(
            "policy_version > 0",
            name=op.f("ck_uvse_finance_group_penalty_assessment_policy_version"),
        ),
        sa.ForeignKeyConstraint(
            ["audit_record_id"],
            ["uvse_audit_record.id"],
            name=op.f("fk_uvse_finance_group_penalty_assessment_audit_record_id_uvse_audit_record"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["cycle_participation_id"],
            ["uvse_finance_contribution_cycle_participation.id"],
            name=op.f(
                "fk_uvse_finance_group_penalty_assessment_cycle_participation_id_uvse_finance_contribution_cycle_participation"
            ),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["group_id"],
            ["uvse_organization.id"],
            name=op.f("fk_uvse_finance_group_penalty_assessment_group_id_uvse_organization"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["member_id"],
            ["uvse_identity.id"],
            name=op.f("fk_uvse_finance_group_penalty_assessment_member_id_uvse_identity"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint(
            "cycle_participation_id", name=op.f("pk_uvse_finance_group_penalty_assessment")
        ),
        sa.UniqueConstraint("audit_record_id", name="uq_finance_group_penalty_assessment_audit"),
    )
    op.create_index(
        "ix_finance_group_penalty_group_due",
        "uvse_finance_group_penalty_assessment",
        ["group_id", "due_at"],
        unique=False,
    )
    op.create_index(
        "ix_finance_group_penalty_member_due",
        "uvse_finance_group_penalty_assessment",
        ["member_id", "due_at"],
        unique=False,
    )

    op.execute(
        """CREATE FUNCTION uvse_group_penalty_history() RETURNS trigger AS $$
        BEGIN
            RAISE EXCEPTION 'Group penalty assessment is immutable' USING ERRCODE = '23514';
        END;
        $$ LANGUAGE plpgsql"""
    )
    op.execute(
        f"CREATE TRIGGER uvse_group_penalty_change BEFORE UPDATE OR DELETE ON {_TABLE} "
        "FOR EACH ROW EXECUTE FUNCTION uvse_group_penalty_history()"
    )
    op.execute(
        f"CREATE TRIGGER uvse_group_penalty_no_truncate BEFORE TRUNCATE ON {_TABLE} "
        "FOR EACH STATEMENT EXECUTE FUNCTION uvse_group_penalty_history()"
    )


def downgrade() -> None:
    if op.get_bind().scalar(sa.text(f"SELECT 1 FROM {_TABLE} LIMIT 1")):
        raise RuntimeError("Group penalty assessment history must be retained")
    op.drop_table(_TABLE)
    op.execute("DROP FUNCTION uvse_group_penalty_history()")
