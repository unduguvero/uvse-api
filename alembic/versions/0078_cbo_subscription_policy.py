"""Add the approved versioned Foundation CBO subscription policy."""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0078_cbo_sub_policy"
down_revision: str | None = "0077_finance_missing_stmt"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TABLE = "uvse_finance_cbo_subscription_policy"
_DEFAULT_ID = "00000000-0000-4000-8000-000000000078"


def upgrade() -> None:
    op.create_table(
        _TABLE,
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("foundation_organization_id", sa.Uuid(), nullable=True),
        sa.Column("foundation_organization_kind", sa.String(length=16), nullable=True),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("state", sa.String(length=16), server_default="draft", nullable=False),
        sa.Column("amount_minor", sa.BigInteger(), nullable=False),
        sa.Column("period_months", sa.Integer(), nullable=False),
        sa.Column("rationale", sa.String(length=500), nullable=False),
        sa.Column("previous_policy_id", sa.Uuid(), nullable=True),
        sa.Column("created_by", sa.Uuid(), nullable=True),
        sa.Column("created_audit_record_id", sa.Uuid(), nullable=True),
        sa.Column("published_audit_record_id", sa.Uuid(), nullable=True),
        sa.Column("effective_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.Column("published_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "version > 0",
            name=op.f("ck_uvse_finance_cbo_subscription_policy_version"),
        ),
        sa.CheckConstraint(
            "amount_minor > 0",
            name=op.f("ck_uvse_finance_cbo_subscription_policy_amount"),
        ),
        sa.CheckConstraint(
            "period_months > 0",
            name=op.f("ck_uvse_finance_cbo_subscription_policy_period_months"),
        ),
        sa.CheckConstraint(
            "length(btrim(rationale)) BETWEEN 1 AND 500",
            name=op.f("ck_uvse_finance_cbo_subscription_policy_rationale"),
        ),
        sa.CheckConstraint(
            "state IN ('draft','published')",
            name=op.f("ck_uvse_finance_cbo_subscription_policy_state"),
        ),
        sa.CheckConstraint(
            "(foundation_organization_id IS NULL AND foundation_organization_kind IS NULL) OR "
            "(foundation_organization_id IS NOT NULL AND foundation_organization_kind = 'foundation')",
            name=op.f("ck_uvse_finance_cbo_subscription_policy_foundation_scope"),
        ),
        sa.CheckConstraint(
            "(foundation_organization_id IS NULL AND created_by IS NULL "
            "AND created_audit_record_id IS NULL AND version = 1 AND previous_policy_id IS NULL) OR "
            "(foundation_organization_id IS NOT NULL AND created_by IS NOT NULL "
            "AND created_audit_record_id IS NOT NULL AND previous_policy_id IS NOT NULL)",
            name=op.f("ck_uvse_finance_cbo_subscription_policy_policy_provenance"),
        ),
        sa.CheckConstraint(
            "(state = 'draft' AND published_at IS NULL AND published_audit_record_id IS NULL) OR "
            "(state = 'published' AND published_at IS NOT NULL AND effective_at >= published_at)",
            name=op.f("ck_uvse_finance_cbo_subscription_policy_publication"),
        ),
        sa.CheckConstraint(
            "foundation_organization_id IS NULL OR state = 'draft' "
            "OR published_audit_record_id IS NOT NULL",
            name=op.f("ck_uvse_finance_cbo_subscription_policy_published_audit"),
        ),
        sa.ForeignKeyConstraint(
            ["foundation_organization_id", "foundation_organization_kind"],
            ["uvse_organization.id", "uvse_organization.kind"],
            ondelete="RESTRICT",
            name=op.f("fk_finance_cbo_subscription_policy_foundation"),
        ),
        sa.ForeignKeyConstraint(
            ["previous_policy_id"],
            [f"{_TABLE}.id"],
            ondelete="RESTRICT",
            name=op.f("fk_finance_cbo_subscription_policy_previous"),
        ),
        sa.ForeignKeyConstraint(
            ["created_by"],
            ["uvse_identity.id"],
            ondelete="RESTRICT",
            name=op.f("fk_uvse_finance_cbo_subscription_policy_created_by_uvse_identity"),
        ),
        sa.ForeignKeyConstraint(
            ["created_audit_record_id"],
            ["uvse_audit_record.id"],
            ondelete="RESTRICT",
            name=op.f(
                "fk_uvse_finance_cbo_subscription_policy_created_audit_record_id_uvse_audit_record"
            ),
        ),
        sa.ForeignKeyConstraint(
            ["published_audit_record_id"],
            ["uvse_audit_record.id"],
            ondelete="RESTRICT",
            name=op.f(
                "fk_uvse_finance_cbo_subscription_policy_published_audit_record_id_uvse_audit_record"
            ),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_uvse_finance_cbo_subscription_policy")),
        sa.UniqueConstraint(
            "id",
            "foundation_organization_id",
            name=op.f("uq_finance_cbo_sub_policy_id_scope"),
        ),
    )
    op.create_index(
        "uq_finance_cbo_sub_policy_global_version",
        _TABLE,
        ["version"],
        unique=True,
        postgresql_where=sa.text("foundation_organization_id IS NULL"),
    )
    op.create_index(
        "uq_finance_cbo_sub_policy_foundation_version",
        _TABLE,
        ["foundation_organization_id", "version"],
        unique=True,
        postgresql_where=sa.text("foundation_organization_id IS NOT NULL"),
    )
    op.create_index(
        "ix_finance_cbo_sub_policy_effective",
        _TABLE,
        ["foundation_organization_id", "state", "effective_at"],
    )
    op.get_bind().execute(
        sa.text(
            f"INSERT INTO {_TABLE} "
            "(id, version, state, amount_minor, period_months, rationale, effective_at, published_at) "
            "VALUES (CAST(:id AS uuid), 1, 'published', 300000, 4, "
            "'Approved CBO subscription baseline from UVSE Finance v1.0.', now(), now())"
        ),
        {"id": _DEFAULT_ID},
    )
    op.execute(
        """CREATE FUNCTION uvse_finance_cbo_subscription_policy_guard()
        RETURNS trigger AS $$
        BEGIN
            IF TG_OP = 'TRUNCATE' OR TG_OP = 'DELETE' THEN
                RAISE EXCEPTION 'CBO subscription policy history is immutable'
                  USING ERRCODE = '55000';
            END IF;
            IF OLD.state <> 'draft' OR NEW.state <> 'published' OR
               (NEW.id, NEW.foundation_organization_id, NEW.foundation_organization_kind,
                NEW.version, NEW.amount_minor, NEW.period_months, NEW.rationale,
                NEW.previous_policy_id,
                NEW.created_by, NEW.created_audit_record_id, NEW.effective_at, NEW.created_at)
               IS DISTINCT FROM
               (OLD.id, OLD.foundation_organization_id, OLD.foundation_organization_kind,
                OLD.version, OLD.amount_minor, OLD.period_months, OLD.rationale,
                OLD.previous_policy_id,
                OLD.created_by, OLD.created_audit_record_id, OLD.effective_at, OLD.created_at)
            THEN
                RAISE EXCEPTION 'CBO subscription policy history is immutable'
                  USING ERRCODE = '55000';
            END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql"""
    )
    op.execute(
        f"CREATE TRIGGER uvse_finance_cbo_subscription_policy_immutable "
        f"BEFORE UPDATE OR DELETE ON {_TABLE} "
        "FOR EACH ROW EXECUTE FUNCTION uvse_finance_cbo_subscription_policy_guard()"
    )
    op.execute(
        f"CREATE TRIGGER uvse_finance_cbo_subscription_policy_no_truncate "
        f"BEFORE TRUNCATE ON {_TABLE} FOR EACH STATEMENT "
        "EXECUTE FUNCTION uvse_finance_cbo_subscription_policy_guard()"
    )


def downgrade() -> None:
    retained = op.get_bind().scalar(
        sa.text(
            f"SELECT EXISTS (SELECT 1 FROM {_TABLE} "
            "WHERE foundation_organization_id IS NOT NULL OR id <> :default_id)"
        ),
        {"default_id": _DEFAULT_ID},
    )
    if retained:
        raise RuntimeError("CBO subscription policy history must be retained")
    op.execute(f"DROP TRIGGER uvse_finance_cbo_subscription_policy_no_truncate ON {_TABLE}")
    op.execute(f"DROP TRIGGER uvse_finance_cbo_subscription_policy_immutable ON {_TABLE}")
    op.execute("DROP FUNCTION uvse_finance_cbo_subscription_policy_guard()")
    op.execute(
        sa.text(f"DELETE FROM {_TABLE} WHERE id = CAST(:default_id AS uuid)").bindparams(
            default_id=_DEFAULT_ID
        )
    )
    op.drop_index("ix_finance_cbo_sub_policy_effective", table_name=_TABLE)
    op.drop_index("uq_finance_cbo_sub_policy_foundation_version", table_name=_TABLE)
    op.drop_index("uq_finance_cbo_sub_policy_global_version", table_name=_TABLE)
    op.drop_table(_TABLE)
