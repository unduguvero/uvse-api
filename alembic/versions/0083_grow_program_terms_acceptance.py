"""Record member acceptance of immutable Grow program terms."""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0083_grow_terms_acceptance"
down_revision: str | None = "0082_grow_program_proposals"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_unique_constraint(
        "uq_finance_grow_enrollment_terms_scope",
        "uvse_finance_grow_program_enrollment",
        ["id", "program_id", "version_id", "identity_id", "membership_id"],
    )
    op.create_table(
        "uvse_finance_grow_program_terms_acceptance",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("enrollment_id", sa.Uuid(), nullable=False),
        sa.Column("program_id", sa.Uuid(), nullable=False),
        sa.Column("version_id", sa.Uuid(), nullable=False),
        sa.Column("identity_id", sa.Uuid(), nullable=False),
        sa.Column("membership_id", sa.Uuid(), nullable=False),
        sa.Column("terms_sha256", sa.String(length=64), nullable=False),
        sa.Column("created_audit_id", sa.Uuid(), nullable=False),
        sa.Column(
            "accepted_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.CheckConstraint(
            "terms_sha256 ~ '^[a-f0-9]{64}$'",
            name=op.f("ck_uvse_finance_grow_program_terms_acceptance_terms_digest"),
        ),
        sa.ForeignKeyConstraint(
            ["enrollment_id", "program_id", "version_id", "identity_id", "membership_id"],
            [
                "uvse_finance_grow_program_enrollment.id",
                "uvse_finance_grow_program_enrollment.program_id",
                "uvse_finance_grow_program_enrollment.version_id",
                "uvse_finance_grow_program_enrollment.identity_id",
                "uvse_finance_grow_program_enrollment.membership_id",
            ],
            name=op.f("fk_grow_terms_enrollment_scope"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["created_audit_id"],
            ["uvse_audit_record.id"],
            name=op.f("fk_grow_terms_created_audit"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_uvse_finance_grow_program_terms_acceptance")),
        sa.UniqueConstraint(
            "enrollment_id",
            name=op.f("uq_finance_grow_terms_enrollment"),
        ),
    )
    op.create_index(
        "ix_finance_grow_terms_acceptance_member",
        "uvse_finance_grow_program_terms_acceptance",
        ["identity_id", "accepted_at"],
    )
    op.execute(
        """
        CREATE FUNCTION uvse_guard_finance_grow_terms_acceptance_immutable()
        RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            RAISE EXCEPTION 'Grow program terms acceptance must be retained'
                USING ERRCODE = '23514';
        END;
        $$
        """
    )
    op.execute(
        """
        CREATE TRIGGER uvse_finance_grow_terms_acceptance_immutable
        BEFORE UPDATE OR DELETE ON uvse_finance_grow_program_terms_acceptance
        FOR EACH ROW EXECUTE FUNCTION uvse_guard_finance_grow_terms_acceptance_immutable()
        """
    )


def downgrade() -> None:
    op.execute(
        """
        DO $$ BEGIN
            IF EXISTS (SELECT 1 FROM uvse_finance_grow_program_terms_acceptance) THEN
                RAISE EXCEPTION 'Grow program terms acceptance must be retained';
            END IF;
        END $$
        """
    )
    op.execute(
        "DROP TRIGGER uvse_finance_grow_terms_acceptance_immutable "
        "ON uvse_finance_grow_program_terms_acceptance"
    )
    op.execute("DROP FUNCTION uvse_guard_finance_grow_terms_acceptance_immutable()")
    op.drop_index(
        "ix_finance_grow_terms_acceptance_member",
        table_name="uvse_finance_grow_program_terms_acceptance",
    )
    op.drop_table("uvse_finance_grow_program_terms_acceptance")
    op.drop_constraint(
        "uq_finance_grow_enrollment_terms_scope",
        "uvse_finance_grow_program_enrollment",
        type_="unique",
    )
