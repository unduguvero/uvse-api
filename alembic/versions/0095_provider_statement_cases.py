"""Store versioned operator ownership without changing statement findings."""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0095_provider_statement_cases"
down_revision: str | None = "0094_activation_fee_recovery"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TABLE = "uvse_finance_provider_statement_case"


def upgrade() -> None:
    op.create_index(
        "ix_finance_statement_case_findings",
        "uvse_finance_provider_statement_result",
        ["evaluated_at", "id"],
        postgresql_where=sa.text("outcome <> 'matched'"),
    )
    op.create_table(
        _TABLE,
        sa.Column("finding_id", sa.Uuid(), nullable=False),
        sa.Column("owner_id", sa.Uuid(), nullable=True),
        sa.Column("state", sa.String(16), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("audit_record_id", sa.Uuid(), nullable=False),
        sa.CheckConstraint(
            "state IN ('open','investigating','escalated')",
            name=op.f("ck_uvse_finance_provider_statement_case_state"),
        ),
        sa.CheckConstraint(
            "(state = 'open') = (owner_id IS NULL)",
            name=op.f("ck_uvse_finance_provider_statement_case_scoped_owner"),
        ),
        sa.CheckConstraint(
            "version > 0", name=op.f("ck_uvse_finance_provider_statement_case_version")
        ),
        sa.ForeignKeyConstraint(
            ["finding_id"],
            ["uvse_finance_provider_statement_result.id"],
            name=op.f(
                "fk_uvse_finance_provider_statement_case_finding_id_uvse_finance_provider_statement_result"
            ),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["owner_id"],
            ["uvse_identity.id"],
            name=op.f("fk_uvse_finance_provider_statement_case_owner_id_uvse_identity"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["audit_record_id"],
            ["uvse_audit_record.id"],
            name=op.f("fk_uvse_finance_provider_statement_case_audit_record_id_uvse_audit_record"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("finding_id", name=op.f("pk_uvse_finance_provider_statement_case")),
        sa.UniqueConstraint("audit_record_id", name="uq_finance_provider_case_audit"),
    )
    op.execute(
        """CREATE FUNCTION uvse_provider_case_guard() RETURNS trigger AS $$
        BEGIN
            IF TG_OP IN ('DELETE','TRUNCATE') THEN
                RAISE EXCEPTION 'Provider statement case history must be retained' USING ERRCODE = '23514';
            END IF;
            IF TG_OP = 'INSERT' THEN
                IF NEW.version <> 1 OR NEW.state <> 'investigating' OR NOT EXISTS (
                    SELECT 1 FROM uvse_finance_provider_statement_result f
                    WHERE f.id = NEW.finding_id AND f.outcome <> 'matched'
                ) THEN
                    RAISE EXCEPTION 'Provider statement case requires an assigned discrepancy' USING ERRCODE = '23514';
                END IF;
                RETURN NEW;
            END IF;
            IF NEW.finding_id <> OLD.finding_id OR NEW.version <> OLD.version + 1
                OR NEW.audit_record_id = OLD.audit_record_id OR NEW.updated_at < OLD.updated_at
                OR NOT (
                    OLD.state = 'open' AND NEW.state = 'investigating'
                    OR OLD.state = 'investigating' AND NEW.state = 'open'
                    OR OLD.state = 'investigating' AND NEW.state = 'escalated'
                        AND NEW.owner_id = OLD.owner_id
                )
            THEN
                RAISE EXCEPTION 'Provider statement case transition is invalid' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql"""
    )
    op.execute(
        f"CREATE TRIGGER uvse_provider_case_update BEFORE INSERT OR UPDATE OR DELETE ON {_TABLE} "
        "FOR EACH ROW EXECUTE FUNCTION uvse_provider_case_guard()"
    )
    op.execute(
        f"CREATE TRIGGER uvse_provider_case_no_truncate BEFORE TRUNCATE ON {_TABLE} "
        "FOR EACH STATEMENT EXECUTE FUNCTION uvse_provider_case_guard()"
    )


def downgrade() -> None:
    if op.get_bind().scalar(sa.text(f"SELECT 1 FROM {_TABLE} LIMIT 1")):
        raise RuntimeError("Provider statement case history must be retained")
    op.drop_table(_TABLE)
    op.drop_index(
        "ix_finance_statement_case_findings", table_name="uvse_finance_provider_statement_result"
    )
    op.execute("DROP FUNCTION uvse_provider_case_guard()")
