"""Persist scoped Group/CBO Grow proposals and their catalogue linkage."""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0082_grow_program_proposals"
down_revision: str | None = "0081_grow_program_enrollment"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "uvse_finance_grow_program_proposal",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("proposer_organization_id", sa.Uuid(), nullable=False),
        sa.Column("proposer_organization_kind", sa.String(length=16), nullable=False),
        sa.Column("publisher_organization_id", sa.Uuid(), nullable=False),
        sa.Column("publisher_organization_kind", sa.String(length=16), nullable=False),
        sa.Column("proposer_identity_id", sa.Uuid(), nullable=False),
        sa.Column("membership_id", sa.Uuid(), nullable=False),
        sa.Column("title", sa.String(length=160), nullable=False),
        sa.Column("objective", sa.String(length=2000), nullable=False),
        sa.Column("sponsor", sa.String(length=160), nullable=False),
        sa.Column("eligibility", sa.String(length=2000), nullable=False),
        sa.Column("capacity", sa.Integer(), nullable=True),
        sa.Column("enrollment_mode", sa.String(length=16), nullable=False),
        sa.Column("enrollment_opens_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("enrollment_closes_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("schedule", sa.String(length=1000), nullable=False),
        sa.Column("budget_minor", sa.BigInteger(), nullable=True),
        sa.Column("currency", sa.String(length=3), server_default="KES", nullable=False),
        sa.Column("benefits", sa.String(length=2000), nullable=False),
        sa.Column("terms", sa.String(length=4000), nullable=False),
        sa.Column("state", sa.String(length=16), server_default="submitted", nullable=False),
        sa.Column("state_revision", sa.Integer(), server_default="1", nullable=False),
        sa.Column("created_audit_id", sa.Uuid(), nullable=False),
        sa.Column("reviewed_by", sa.Uuid(), nullable=True),
        sa.Column("reviewed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("decision_audit_id", sa.Uuid(), nullable=True),
        sa.Column("published_program_id", sa.Uuid(), nullable=True),
        sa.Column("decline_reason", sa.String(length=500), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.CheckConstraint(
            "proposer_organization_kind IN ('cbo','group')",
            name=op.f("ck_uvse_finance_grow_program_proposal_proposer_kind"),
        ),
        sa.CheckConstraint(
            "publisher_organization_kind IN ('foundation','branch')",
            name=op.f("ck_uvse_finance_grow_program_proposal_publisher_kind"),
        ),
        sa.CheckConstraint(
            "capacity IS NULL OR capacity > 0",
            name=op.f("ck_uvse_finance_grow_program_proposal_capacity"),
        ),
        sa.CheckConstraint(
            "budget_minor IS NULL OR budget_minor >= 0",
            name=op.f("ck_uvse_finance_grow_program_proposal_budget"),
        ),
        sa.CheckConstraint(
            "currency = 'KES'",
            name=op.f("ck_uvse_finance_grow_program_proposal_currency"),
        ),
        sa.CheckConstraint(
            "enrollment_mode IN ('open','invitation','approval')",
            name=op.f("ck_uvse_finance_grow_program_proposal_enrollment_mode"),
        ),
        sa.CheckConstraint(
            "enrollment_opens_at < enrollment_closes_at",
            name=op.f("ck_uvse_finance_grow_program_proposal_enrollment_window"),
        ),
        sa.CheckConstraint(
            "state IN ('submitted','published','declined')",
            name=op.f("ck_uvse_finance_grow_program_proposal_state"),
        ),
        sa.CheckConstraint(
            "state_revision > 0",
            name=op.f("ck_uvse_finance_grow_program_proposal_state_revision"),
        ),
        sa.CheckConstraint(
            "(state = 'submitted' AND reviewed_by IS NULL AND reviewed_at IS NULL "
            "AND decision_audit_id IS NULL AND published_program_id IS NULL "
            "AND decline_reason IS NULL) OR "
            "(state = 'published' AND reviewed_by IS NOT NULL AND reviewed_at IS NOT NULL "
            "AND decision_audit_id IS NOT NULL AND published_program_id IS NOT NULL "
            "AND decline_reason IS NULL) OR "
            "(state = 'declined' AND reviewed_by IS NOT NULL AND reviewed_at IS NOT NULL "
            "AND decision_audit_id IS NOT NULL AND published_program_id IS NULL "
            "AND decline_reason IS NOT NULL)",
            name=op.f("ck_uvse_finance_grow_program_proposal_review_state"),
        ),
        sa.CheckConstraint(
            "decline_reason IS NULL OR length(trim(decline_reason)) BETWEEN 10 AND 500",
            name=op.f("ck_uvse_finance_grow_program_proposal_decline_reason"),
        ),
        sa.ForeignKeyConstraint(
            ["proposer_organization_id", "proposer_organization_kind"],
            ["uvse_organization.id", "uvse_organization.kind"],
            name=op.f("fk_grow_proposal_proposer_organization"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["publisher_organization_id", "publisher_organization_kind"],
            ["uvse_organization.id", "uvse_organization.kind"],
            name=op.f("fk_grow_proposal_publisher_organization"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["membership_id", "proposer_identity_id"],
            ["uvse_membership.id", "uvse_membership.user_id"],
            name=op.f("fk_grow_proposal_membership_identity"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["proposer_identity_id"],
            ["uvse_identity.id"],
            name=op.f("fk_grow_proposal_proposer_identity"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["created_audit_id"],
            ["uvse_audit_record.id"],
            name=op.f("fk_grow_proposal_created_audit"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["reviewed_by"],
            ["uvse_identity.id"],
            name=op.f("fk_grow_proposal_reviewer"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["decision_audit_id"],
            ["uvse_audit_record.id"],
            name=op.f("fk_grow_proposal_decision_audit"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["published_program_id"],
            ["uvse_finance_grow_program.id"],
            name=op.f("fk_grow_proposal_published_program"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_uvse_finance_grow_program_proposal")),
    )
    op.create_index(
        "ix_finance_grow_program_proposal_review",
        "uvse_finance_grow_program_proposal",
        ["publisher_organization_id", "state", "created_at"],
    )
    op.create_index(
        "ix_finance_grow_program_proposal_member",
        "uvse_finance_grow_program_proposal",
        ["membership_id", "created_at"],
    )
    op.execute(
        """
        CREATE FUNCTION uvse_guard_finance_grow_program_proposal_history()
        RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP = 'DELETE' THEN
                RAISE EXCEPTION 'Grow program proposal history must be retained'
                    USING ERRCODE = '23514';
            END IF;
            IF (to_jsonb(NEW) - ARRAY[
                'state','state_revision','reviewed_by','reviewed_at','decision_audit_id',
                'published_program_id','decline_reason'
            ]) IS DISTINCT FROM (to_jsonb(OLD) - ARRAY[
                'state','state_revision','reviewed_by','reviewed_at','decision_audit_id',
                'published_program_id','decline_reason'
            ]) THEN
                RAISE EXCEPTION 'Grow program proposal content is immutable'
                    USING ERRCODE = '23514';
            END IF;
            IF OLD.state <> 'submitted' OR NEW.state NOT IN ('published','declined') OR
               NEW.state_revision <> OLD.state_revision + 1 THEN
                RAISE EXCEPTION 'Grow program proposal transition is invalid'
                    USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$
        """
    )
    op.execute(
        """
        CREATE TRIGGER uvse_finance_grow_program_proposal_history
        BEFORE UPDATE OR DELETE ON uvse_finance_grow_program_proposal
        FOR EACH ROW EXECUTE FUNCTION uvse_guard_finance_grow_program_proposal_history()
        """
    )


def downgrade() -> None:
    op.execute(
        """
        DO $$ BEGIN
            IF EXISTS (SELECT 1 FROM uvse_finance_grow_program_proposal) THEN
                RAISE EXCEPTION 'Grow program proposal history must be retained';
            END IF;
        END $$
        """
    )
    op.execute(
        "DROP TRIGGER uvse_finance_grow_program_proposal_history "
        "ON uvse_finance_grow_program_proposal"
    )
    op.execute("DROP FUNCTION uvse_guard_finance_grow_program_proposal_history()")
    op.drop_index(
        "ix_finance_grow_program_proposal_member",
        table_name="uvse_finance_grow_program_proposal",
    )
    op.drop_index(
        "ix_finance_grow_program_proposal_review",
        table_name="uvse_finance_grow_program_proposal",
    )
    op.drop_table("uvse_finance_grow_program_proposal")
