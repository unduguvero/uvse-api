"""Add audited, capacity-safe enrollment for published Grow programs."""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0081_grow_program_enrollment"
down_revision: str | None = "0080_grow_program_catalogue"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_unique_constraint(
        "uq_finance_grow_program_version_id_program",
        "uvse_finance_grow_program_version",
        ["id", "program_id"],
    )
    op.create_table(
        "uvse_finance_grow_program_enrollment",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("program_id", sa.Uuid(), nullable=False),
        sa.Column("version_id", sa.Uuid(), nullable=False),
        sa.Column("state_revision", sa.Integer(), nullable=False),
        sa.Column("identity_id", sa.Uuid(), nullable=False),
        sa.Column("membership_id", sa.Uuid(), nullable=False),
        sa.Column("state", sa.String(length=16), nullable=False),
        sa.Column("created_by", sa.Uuid(), nullable=False),
        sa.Column("invited_by", sa.Uuid(), nullable=True),
        sa.Column("invited_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("enrolled_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("decided_by", sa.Uuid(), nullable=True),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.CheckConstraint(
            "state IN ('requested','invited','enrolled','declined')",
            name=op.f("ck_uvse_finance_grow_program_enrollment_state"),
        ),
        sa.CheckConstraint(
            "state_revision > 0",
            name=op.f("ck_uvse_finance_grow_program_enrollment_state_revision"),
        ),
        sa.CheckConstraint(
            "((invited_by IS NULL AND invited_at IS NULL) OR "
            "(invited_by IS NOT NULL AND invited_at IS NOT NULL)) AND "
            "(state <> 'invited' OR invited_by IS NOT NULL)",
            name=op.f("ck_uvse_finance_grow_program_enrollment_invitation"),
        ),
        sa.CheckConstraint(
            "(state = 'enrolled' AND enrolled_at IS NOT NULL) OR "
            "(state <> 'enrolled' AND enrolled_at IS NULL)",
            name=op.f("ck_uvse_finance_grow_program_enrollment_enrolled_time"),
        ),
        sa.CheckConstraint(
            "(state = 'declined' AND decided_by IS NOT NULL AND decided_at IS NOT NULL) OR "
            "(state = 'enrolled' AND ((decided_by IS NULL AND decided_at IS NULL) OR "
            "(decided_by IS NOT NULL AND decided_at IS NOT NULL))) OR "
            "(state IN ('requested','invited') AND decided_by IS NULL AND decided_at IS NULL)",
            name=op.f("ck_uvse_finance_grow_program_enrollment_decision"),
        ),
        sa.ForeignKeyConstraint(
            ["program_id"],
            ["uvse_finance_grow_program.id"],
            name=op.f("fk_grow_enrollment_program"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["version_id", "program_id"],
            [
                "uvse_finance_grow_program_version.id",
                "uvse_finance_grow_program_version.program_id",
            ],
            name=op.f("fk_grow_enrollment_version_program"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["identity_id"],
            ["uvse_identity.id"],
            name=op.f("fk_grow_enrollment_identity"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["membership_id", "identity_id"],
            ["uvse_membership.id", "uvse_membership.user_id"],
            name=op.f("fk_grow_enrollment_membership"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["created_by"],
            ["uvse_identity.id"],
            name=op.f("fk_grow_enrollment_creator"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["invited_by"],
            ["uvse_identity.id"],
            name=op.f("fk_grow_enrollment_inviter"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["decided_by"],
            ["uvse_identity.id"],
            name=op.f("fk_grow_enrollment_decider"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_uvse_finance_grow_program_enrollment")),
        sa.UniqueConstraint(
            "program_id",
            "identity_id",
            name=op.f("uq_finance_grow_program_enrollment_member"),
        ),
    )
    op.create_index(
        "ix_finance_grow_program_enrollment_queue",
        "uvse_finance_grow_program_enrollment",
        ["program_id", "state", "created_at"],
    )
    op.create_index(
        "ix_finance_grow_program_enrollment_member",
        "uvse_finance_grow_program_enrollment",
        ["identity_id", "state", "created_at"],
    )
    op.execute(
        """
        CREATE FUNCTION uvse_guard_finance_grow_program_enrollment_history()
        RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP = 'DELETE' THEN
                RAISE EXCEPTION 'Grow program enrollment history must be retained'
                    USING ERRCODE = '23514';
            END IF;
            IF (to_jsonb(NEW) - ARRAY['state','state_revision','enrolled_at','decided_by','decided_at','updated_at'])
               IS DISTINCT FROM
               (to_jsonb(OLD) - ARRAY['state','state_revision','enrolled_at','decided_by','decided_at','updated_at']) THEN
                RAISE EXCEPTION 'Grow program enrollment identity and version are immutable'
                    USING ERRCODE = '23514';
            END IF;
            IF NEW.state_revision <> OLD.state_revision + 1 OR NOT (
                (OLD.state = 'requested' AND NEW.state IN ('enrolled','declined')) OR
                (OLD.state = 'invited' AND NEW.state IN ('enrolled','declined'))
            ) THEN
                RAISE EXCEPTION 'Grow program enrollment transition is invalid'
                    USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$
        """
    )
    op.execute(
        """
        CREATE TRIGGER uvse_finance_grow_program_enrollment_history
        BEFORE UPDATE OR DELETE ON uvse_finance_grow_program_enrollment
        FOR EACH ROW EXECUTE FUNCTION uvse_guard_finance_grow_program_enrollment_history()
        """
    )


def downgrade() -> None:
    op.execute(
        """
        DO $$ BEGIN
            IF EXISTS (SELECT 1 FROM uvse_finance_grow_program_enrollment) THEN
                RAISE EXCEPTION 'Grow program enrollment history must be retained';
            END IF;
        END $$
        """
    )
    op.execute(
        "DROP TRIGGER uvse_finance_grow_program_enrollment_history "
        "ON uvse_finance_grow_program_enrollment"
    )
    op.execute("DROP FUNCTION uvse_guard_finance_grow_program_enrollment_history()")
    op.drop_index(
        "ix_finance_grow_program_enrollment_member",
        table_name="uvse_finance_grow_program_enrollment",
    )
    op.drop_index(
        "ix_finance_grow_program_enrollment_queue",
        table_name="uvse_finance_grow_program_enrollment",
    )
    op.drop_table("uvse_finance_grow_program_enrollment")
    op.drop_constraint(
        "uq_finance_grow_program_version_id_program",
        "uvse_finance_grow_program_version",
        type_="unique",
    )
