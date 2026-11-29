"""Add owner-scoped savings account mappings without duplicating balances."""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0072_finance_savings_account"
down_revision: str | None = "0071_mgr_pending_cycle_rotation"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TABLE = "uvse_finance_savings_account"
_LEGACY_CBO_SAVINGS = "finance:mgr:savings:%"


def upgrade() -> None:
    op.create_table(
        TABLE,
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("owner_type", sa.String(length=16), nullable=False),
        sa.Column("owner_identity_id", sa.Uuid(), nullable=True),
        sa.Column("owner_organization_id", sa.Uuid(), nullable=True),
        sa.Column("owner_organization_kind", sa.String(length=16), nullable=True),
        sa.Column("purpose", sa.String(length=32), nullable=False),
        sa.Column("ledger_account_id", sa.Uuid(), nullable=False),
        sa.Column("currency", sa.String(length=3), server_default="KES", nullable=False),
        sa.Column("state", sa.String(length=16), server_default="active", nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.CheckConstraint(
            "owner_type IN ('identity','organization')",
            name=op.f("ck_uvse_finance_savings_account_owner_type"),
        ),
        sa.CheckConstraint(
            "(owner_type = 'identity' AND owner_identity_id IS NOT NULL "
            "AND owner_organization_id IS NULL AND owner_organization_kind IS NULL) OR "
            "(owner_type = 'organization' AND owner_identity_id IS NULL "
            "AND owner_organization_id IS NOT NULL AND owner_organization_kind IS NOT NULL)",
            name=op.f("ck_uvse_finance_savings_account_owner"),
        ),
        sa.CheckConstraint(
            "purpose IN ('personal_savings','group_savings','cbo_savings',"
            "'branch_reserve','foundation_reserve','project_savings')",
            name=op.f("ck_uvse_finance_savings_account_purpose"),
        ),
        sa.CheckConstraint(
            "owner_organization_kind IS NULL OR owner_organization_kind IN "
            "('group','cbo','branch','foundation')",
            name=op.f("ck_uvse_finance_savings_account_organization_kind"),
        ),
        sa.CheckConstraint(
            "(owner_type = 'identity' AND purpose = 'personal_savings') OR "
            "(owner_type = 'organization' AND "
            "((owner_organization_kind = 'group' AND purpose = 'group_savings') OR "
            "(owner_organization_kind = 'cbo' AND purpose = 'cbo_savings') OR "
            "(owner_organization_kind = 'branch' AND purpose = 'branch_reserve') OR "
            "(owner_organization_kind = 'foundation' AND purpose = 'foundation_reserve')))",
            name=op.f("ck_uvse_finance_savings_account_owner_purpose"),
        ),
        sa.CheckConstraint(
            "state IN ('active','frozen','closed')",
            name=op.f("ck_uvse_finance_savings_account_state"),
        ),
        sa.CheckConstraint(
            "currency = 'KES'", name=op.f("ck_uvse_finance_savings_account_currency")
        ),
        sa.ForeignKeyConstraint(
            ["owner_identity_id"],
            ["uvse_identity.id"],
            ondelete="RESTRICT",
            name=op.f("fk_uvse_finance_savings_account_identity"),
        ),
        sa.ForeignKeyConstraint(
            ["owner_organization_id", "owner_organization_kind"],
            ["uvse_organization.id", "uvse_organization.kind"],
            ondelete="RESTRICT",
            name=op.f("fk_uvse_finance_savings_account_organization"),
        ),
        sa.ForeignKeyConstraint(
            ["ledger_account_id"],
            ["uvse_finance_account.id"],
            ondelete="RESTRICT",
            name=op.f("fk_uvse_finance_savings_account_ledger"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_uvse_finance_savings_account")),
        sa.UniqueConstraint(
            "owner_organization_id",
            "owner_organization_kind",
            "purpose",
            name="uq_uvse_finance_savings_account_organization_purpose",
        ),
        sa.UniqueConstraint("ledger_account_id", name="uq_uvse_finance_savings_account_ledger"),
    )
    op.create_index(
        "uq_uvse_finance_savings_account_identity_purpose",
        TABLE,
        ["owner_identity_id", "purpose"],
        unique=True,
        postgresql_where=sa.text("owner_identity_id IS NOT NULL"),
    )

    connection = op.get_bind()
    orphan_count = connection.scalar(
        sa.text(
            "SELECT count(*) FROM uvse_finance_account AS account "
            "WHERE account.code LIKE :legacy_pattern AND NOT EXISTS ("
            "SELECT 1 FROM uvse_organization AS organization "
            "WHERE organization.kind = 'cbo' "
            "AND account.code = 'finance:mgr:savings:' || organization.id::text)"
        ),
        {"legacy_pattern": _LEGACY_CBO_SAVINGS},
    )
    if int(orphan_count or 0) > 0:
        raise RuntimeError("finance_savings_legacy_cbo_owner_unavailable")

    invalid_count = connection.scalar(
        sa.text(
            "SELECT count(*) FROM uvse_finance_account AS account "
            "JOIN uvse_organization AS organization "
            "ON account.code = 'finance:mgr:savings:' || organization.id::text "
            "WHERE organization.kind = 'cbo' "
            "AND (account.account_type <> 'liability' OR account.normal_side <> 'credit' "
            "OR account.currency <> 'KES')"
        )
    )
    if int(invalid_count or 0) > 0:
        raise RuntimeError("finance_savings_legacy_cbo_account_invalid")

    connection.execute(
        sa.text(
            "INSERT INTO uvse_finance_savings_account ("
            "id, owner_type, owner_identity_id, owner_organization_id, "
            "owner_organization_kind, purpose, ledger_account_id, currency, state, created_at) "
            "SELECT gen_random_uuid(), 'organization', NULL, organization.id, organization.kind, "
            "'cbo_savings', account.id, account.currency, account.state, account.created_at "
            "FROM uvse_finance_account AS account "
            "JOIN uvse_organization AS organization "
            "ON account.code = 'finance:mgr:savings:' || organization.id::text "
            "WHERE organization.kind = 'cbo'"
        )
    )


def downgrade() -> None:
    connection = op.get_bind()
    savings_accounts = connection.scalar(sa.text(f"SELECT count(*) FROM {TABLE}"))
    if int(savings_accounts or 0) > 0:
        raise RuntimeError("finance_savings_accounts_preserved")
    op.drop_index("uq_uvse_finance_savings_account_identity_purpose", table_name=TABLE)
    op.drop_table(TABLE)
