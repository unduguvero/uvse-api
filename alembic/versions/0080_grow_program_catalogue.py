"""Add a scoped, versioned Grow program catalogue."""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0080_grow_program_catalogue"
down_revision: str | None = "0079_finance_cbo_subscriptions"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "uvse_finance_grow_program",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("publisher_organization_id", sa.Uuid(), nullable=False),
        sa.Column("publisher_organization_kind", sa.String(length=16), nullable=False),
        sa.Column("created_by", sa.Uuid(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.CheckConstraint(
            "publisher_organization_kind IN ('foundation','branch')",
            name=op.f("ck_uvse_finance_grow_program_publisher_kind"),
        ),
        sa.ForeignKeyConstraint(
            ["created_by"],
            ["uvse_identity.id"],
            name=op.f("fk_grow_program_creator"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["publisher_organization_id", "publisher_organization_kind"],
            ["uvse_organization.id", "uvse_organization.kind"],
            name=op.f("fk_finance_grow_program_publisher"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_uvse_finance_grow_program")),
        sa.UniqueConstraint(
            "id",
            "publisher_organization_id",
            "publisher_organization_kind",
            name=op.f("uq_finance_grow_program_publisher_scope"),
        ),
    )
    op.create_table(
        "uvse_finance_grow_program_version",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("program_id", sa.Uuid(), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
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
        sa.Column("state", sa.String(length=16), server_default="draft", nullable=False),
        sa.Column("created_by", sa.Uuid(), nullable=False),
        sa.Column("created_audit_id", sa.Uuid(), nullable=False),
        sa.Column("published_by", sa.Uuid(), nullable=True),
        sa.Column("published_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("published_audit_id", sa.Uuid(), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.CheckConstraint(
            "version > 0", name=op.f("ck_uvse_finance_grow_program_version_version")
        ),
        sa.CheckConstraint(
            "state IN ('draft','published')",
            name=op.f("ck_uvse_finance_grow_program_version_state"),
        ),
        sa.CheckConstraint(
            "capacity IS NULL OR capacity > 0",
            name=op.f("ck_uvse_finance_grow_program_version_capacity"),
        ),
        sa.CheckConstraint(
            "budget_minor IS NULL OR budget_minor >= 0",
            name=op.f("ck_uvse_finance_grow_program_version_budget"),
        ),
        sa.CheckConstraint(
            "currency = 'KES'",
            name=op.f("ck_uvse_finance_grow_program_version_currency"),
        ),
        sa.CheckConstraint(
            "enrollment_mode IN ('open','invitation','approval')",
            name=op.f("ck_uvse_finance_grow_program_version_enrollment_mode"),
        ),
        sa.CheckConstraint(
            "enrollment_opens_at < enrollment_closes_at",
            name=op.f("ck_uvse_finance_grow_program_version_enrollment_window"),
        ),
        sa.CheckConstraint(
            "(state = 'draft' AND published_by IS NULL AND published_at IS NULL AND published_audit_id IS NULL) OR "
            "(state = 'published' AND published_by IS NOT NULL AND published_at IS NOT NULL AND published_audit_id IS NOT NULL)",
            name=op.f("ck_uvse_finance_grow_program_version_publication"),
        ),
        sa.ForeignKeyConstraint(
            ["program_id"],
            ["uvse_finance_grow_program.id"],
            name=op.f("fk_grow_program_version_program"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["created_by"],
            ["uvse_identity.id"],
            name=op.f("fk_grow_program_version_creator"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["created_audit_id"],
            ["uvse_audit_record.id"],
            name=op.f("fk_grow_program_version_created_audit"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["published_by"],
            ["uvse_identity.id"],
            name=op.f("fk_grow_program_version_publisher"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["published_audit_id"],
            ["uvse_audit_record.id"],
            name=op.f("fk_grow_program_version_published_audit"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_uvse_finance_grow_program_version")),
        sa.UniqueConstraint("program_id", "version", name=op.f("uq_finance_grow_program_version")),
    )
    op.create_index(
        "uq_finance_grow_program_draft_version",
        "uvse_finance_grow_program_version",
        ["program_id"],
        unique=True,
        postgresql_where=sa.text("state = 'draft'"),
    )
    op.create_index(
        "ix_finance_grow_program_version_public",
        "uvse_finance_grow_program_version",
        ["state", "program_id", "version"],
    )
    op.execute(
        """
        CREATE FUNCTION uvse_guard_finance_grow_program_version_immutable()
        RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP = 'DELETE' THEN
                RAISE EXCEPTION 'Grow program catalogue history must be retained'
                    USING ERRCODE = '23514';
            END IF;
            IF OLD.state <> 'draft' OR NEW.state <> 'published' THEN
                RAISE EXCEPTION 'Published Grow program versions are immutable'
                    USING ERRCODE = '23514';
            END IF;
            IF (to_jsonb(NEW) - ARRAY['state','published_by','published_at','published_audit_id'])
               IS DISTINCT FROM
               (to_jsonb(OLD) - ARRAY['state','published_by','published_at','published_audit_id']) THEN
                RAISE EXCEPTION 'Grow program publication cannot change draft content'
                    USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$
        """
    )
    op.execute(
        """
        CREATE TRIGGER uvse_finance_grow_program_version_immutable
        BEFORE UPDATE OR DELETE ON uvse_finance_grow_program_version
        FOR EACH ROW EXECUTE FUNCTION uvse_guard_finance_grow_program_version_immutable()
        """
    )


def downgrade() -> None:
    op.execute(
        """
        DO $$ BEGIN
            IF EXISTS (SELECT 1 FROM uvse_finance_grow_program) THEN
                RAISE EXCEPTION 'Grow program catalogue history must be retained';
            END IF;
        END $$
        """
    )
    op.execute(
        "DROP TRIGGER uvse_finance_grow_program_version_immutable ON uvse_finance_grow_program_version"
    )
    op.execute("DROP FUNCTION uvse_guard_finance_grow_program_version_immutable()")
    op.drop_index(
        "ix_finance_grow_program_version_public",
        table_name="uvse_finance_grow_program_version",
    )
    op.drop_index(
        "uq_finance_grow_program_draft_version",
        table_name="uvse_finance_grow_program_version",
    )
    op.drop_table("uvse_finance_grow_program_version")
    op.drop_table("uvse_finance_grow_program")
