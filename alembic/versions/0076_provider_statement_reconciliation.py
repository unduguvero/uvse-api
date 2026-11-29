"""Import normalized provider statement evidence and immutable match results."""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0076_provider_statement_recon"
down_revision: str | None = "0075_finance_journal_recon"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TABLES = (
    "uvse_finance_provider_statement_batch",
    "uvse_finance_provider_statement_line",
    "uvse_finance_provider_statement_reference",
    "uvse_finance_provider_statement_run",
    "uvse_finance_provider_statement_result",
)
_TRIGGER_FUNCTION = "uvse_finance_provider_statement_append_only"


def upgrade() -> None:
    op.create_table(
        "uvse_finance_provider_statement_batch",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("provider_key", sa.String(length=32), nullable=False),
        sa.Column("statement_reference", sa.String(length=120), nullable=False),
        sa.Column("source_sha256", sa.String(length=64), nullable=False),
        sa.Column("window_start", sa.DateTime(timezone=True), nullable=False),
        sa.Column("window_end", sa.DateTime(timezone=True), nullable=False),
        sa.Column("imported_audit_id", sa.Uuid(), nullable=False),
        sa.Column(
            "imported_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.CheckConstraint(
            "provider_key IN ('mpesa_daraja_b2c','mpesa_daraja_stk')",
            name=op.f("ck_uvse_finance_provider_statement_batch_provider"),
        ),
        sa.CheckConstraint(
            "length(statement_reference) BETWEEN 1 AND 120",
            name=op.f("ck_uvse_finance_provider_statement_batch_statement_reference"),
        ),
        sa.CheckConstraint(
            "source_sha256 ~ '^[a-f0-9]{64}$'",
            name=op.f("ck_uvse_finance_provider_statement_batch_source_sha256"),
        ),
        sa.CheckConstraint(
            "window_start < window_end",
            name=op.f("ck_uvse_finance_provider_statement_batch_window"),
        ),
        sa.ForeignKeyConstraint(
            ["imported_audit_id"],
            ["uvse_audit_record.id"],
            ondelete="RESTRICT",
            name=op.f(
                "fk_uvse_finance_provider_statement_batch_imported_audit_id_uvse_audit_record"
            ),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_uvse_finance_provider_statement_batch")),
        sa.UniqueConstraint(
            "provider_key",
            "statement_reference",
            name="uq_finance_provider_statement_source",
        ),
    )
    op.create_index(
        "ix_finance_provider_statement_window",
        "uvse_finance_provider_statement_batch",
        ["provider_key", "window_start", "window_end"],
    )
    op.create_table(
        "uvse_finance_provider_statement_line",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("batch_id", sa.Uuid(), nullable=False),
        sa.Column("source_line_number", sa.Integer(), nullable=False),
        sa.Column("record_kind", sa.String(length=24), nullable=False),
        sa.Column("provider_reference", sa.String(length=120), nullable=False),
        sa.Column("direction", sa.String(length=8), nullable=False),
        sa.Column("amount_minor", sa.BigInteger(), nullable=False),
        sa.Column("currency", sa.String(length=3), nullable=False),
        sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("normalized_sha256", sa.String(length=64), nullable=False),
        sa.Column(
            "recorded_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.CheckConstraint(
            "source_line_number > 0",
            name=op.f("ck_uvse_finance_provider_statement_line_source_line_number"),
        ),
        sa.CheckConstraint(
            "record_kind IN ('deposit','payout','payout_reversal')",
            name=op.f("ck_uvse_finance_provider_statement_line_record_kind"),
        ),
        sa.CheckConstraint(
            "length(provider_reference) BETWEEN 1 AND 120",
            name=op.f("ck_uvse_finance_provider_statement_line_provider_reference"),
        ),
        sa.CheckConstraint(
            "direction IN ('debit','credit')",
            name=op.f("ck_uvse_finance_provider_statement_line_direction"),
        ),
        sa.CheckConstraint(
            "amount_minor > 0",
            name=op.f("ck_uvse_finance_provider_statement_line_amount"),
        ),
        sa.CheckConstraint(
            "currency ~ '^[A-Z]{3}$'",
            name=op.f("ck_uvse_finance_provider_statement_line_currency"),
        ),
        sa.CheckConstraint(
            "normalized_sha256 ~ '^[a-f0-9]{64}$'",
            name=op.f("ck_uvse_finance_provider_statement_line_normalized_sha256"),
        ),
        sa.ForeignKeyConstraint(
            ["batch_id"],
            ["uvse_finance_provider_statement_batch.id"],
            ondelete="RESTRICT",
            name=op.f(
                "fk_uvse_finance_provider_statement_line_batch_id_uvse_finance_provider_statement_batch"
            ),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_uvse_finance_provider_statement_line")),
        sa.UniqueConstraint(
            "batch_id", "source_line_number", name="uq_finance_statement_batch_line"
        ),
    )
    op.create_index(
        "ix_finance_statement_line_reference",
        "uvse_finance_provider_statement_line",
        ["provider_reference"],
    )
    op.create_table(
        "uvse_finance_provider_statement_reference",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("provider_key", sa.String(length=32), nullable=False),
        sa.Column("provider_reference", sa.String(length=120), nullable=False),
        sa.Column("statement_line_id", sa.Uuid(), nullable=False),
        sa.Column(
            "claimed_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.CheckConstraint(
            "provider_key IN ('mpesa_daraja_b2c','mpesa_daraja_stk')",
            name=op.f("ck_uvse_finance_provider_statement_reference_provider"),
        ),
        sa.CheckConstraint(
            "length(provider_reference) BETWEEN 1 AND 120",
            name=op.f("ck_uvse_finance_provider_statement_reference_provider_reference"),
        ),
        sa.ForeignKeyConstraint(
            ["statement_line_id"],
            ["uvse_finance_provider_statement_line.id"],
            ondelete="RESTRICT",
            name=op.f(
                "fk_uvse_finance_provider_statement_reference_statement_line_id_uvse_finance_provider_statement_line"
            ),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_uvse_finance_provider_statement_reference")),
        sa.UniqueConstraint(
            "provider_key",
            "provider_reference",
            name="uq_finance_statement_provider_reference",
        ),
        sa.UniqueConstraint("statement_line_id", name="uq_finance_statement_reference_line"),
    )
    op.create_table(
        "uvse_finance_provider_statement_run",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("batch_id", sa.Uuid(), nullable=False),
        sa.Column("run_reference", sa.String(length=120), nullable=False),
        sa.Column("audit_record_id", sa.Uuid(), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.CheckConstraint(
            "length(run_reference) BETWEEN 1 AND 120",
            name=op.f("ck_uvse_finance_provider_statement_run_run_reference"),
        ),
        sa.ForeignKeyConstraint(
            ["batch_id"],
            ["uvse_finance_provider_statement_batch.id"],
            ondelete="RESTRICT",
            name=op.f(
                "fk_uvse_finance_provider_statement_run_batch_id_uvse_finance_provider_statement_batch"
            ),
        ),
        sa.ForeignKeyConstraint(
            ["audit_record_id"],
            ["uvse_audit_record.id"],
            ondelete="RESTRICT",
            name=op.f("fk_uvse_finance_provider_statement_run_audit_record_id_uvse_audit_record"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_uvse_finance_provider_statement_run")),
        sa.UniqueConstraint("batch_id", "run_reference", name="uq_finance_statement_batch_run"),
    )
    op.create_index(
        "ix_finance_statement_run_created",
        "uvse_finance_provider_statement_run",
        ["batch_id", "created_at"],
    )
    op.create_table(
        "uvse_finance_provider_statement_result",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("run_id", sa.Uuid(), nullable=False),
        sa.Column("statement_line_id", sa.Uuid(), nullable=False),
        sa.Column("duplicate_of_line_id", sa.Uuid(), nullable=True),
        sa.Column("journal_batch_id", sa.Uuid(), nullable=True),
        sa.Column("ledger_consistent", sa.Boolean(), nullable=True),
        sa.Column("outcome", sa.String(length=40), nullable=False),
        sa.Column("deposit_intent_id", sa.Uuid(), nullable=True),
        sa.Column("payout_intent_id", sa.Uuid(), nullable=True),
        sa.Column("payout_reversal_intent_id", sa.Uuid(), nullable=True),
        sa.Column("expected_amount_minor", sa.BigInteger(), nullable=True),
        sa.Column("observed_amount_minor", sa.BigInteger(), nullable=False),
        sa.Column("expected_currency", sa.String(length=3), nullable=True),
        sa.Column("observed_currency", sa.String(length=3), nullable=False),
        sa.Column("expected_direction", sa.String(length=8), nullable=True),
        sa.Column("observed_direction", sa.String(length=8), nullable=False),
        sa.Column(
            "evaluated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.CheckConstraint(
            "outcome IN ('matched','ledger_mismatch','unexpected_provider_success',"
            "'missing_internal_intent','duplicate_statement_reference','amount_mismatch',"
            "'currency_mismatch','direction_mismatch')",
            name=op.f("ck_uvse_finance_provider_statement_result_outcome"),
        ),
        sa.CheckConstraint(
            "(outcome IN ('matched','ledger_mismatch','unexpected_provider_success','amount_mismatch',"
            "'currency_mismatch','direction_mismatch') AND "
            "num_nonnulls(deposit_intent_id, payout_intent_id, payout_reversal_intent_id) = 1 "
            "AND expected_amount_minor IS NOT NULL AND expected_currency IS NOT NULL "
            "AND expected_direction IS NOT NULL) OR "
            "(outcome IN ('missing_internal_intent','duplicate_statement_reference') AND "
            "num_nonnulls(deposit_intent_id, payout_intent_id, payout_reversal_intent_id) = 0 "
            "AND expected_amount_minor IS NULL AND expected_currency IS NULL "
            "AND expected_direction IS NULL)",
            name=op.f("ck_uvse_finance_provider_statement_result_matched_intent"),
        ),
        sa.CheckConstraint(
            "(outcome = 'duplicate_statement_reference' AND duplicate_of_line_id IS NOT NULL) OR "
            "(outcome <> 'duplicate_statement_reference' AND duplicate_of_line_id IS NULL)",
            name=op.f("ck_uvse_finance_provider_statement_result_duplicate_target"),
        ),
        sa.CheckConstraint(
            "(outcome = 'matched' AND journal_batch_id IS NOT NULL AND ledger_consistent IS TRUE) OR "
            "(outcome = 'ledger_mismatch' AND journal_batch_id IS NOT NULL AND ledger_consistent IS FALSE) OR "
            "(outcome NOT IN ('matched','ledger_mismatch'))",
            name=op.f("ck_uvse_finance_provider_statement_result_journal_match"),
        ),
        sa.CheckConstraint(
            "expected_amount_minor IS NULL OR expected_amount_minor > 0",
            name=op.f("ck_uvse_finance_provider_statement_result_expected_amount"),
        ),
        sa.CheckConstraint(
            "observed_amount_minor > 0",
            name=op.f("ck_uvse_finance_provider_statement_result_observed_amount"),
        ),
        sa.CheckConstraint(
            "expected_currency IS NULL OR expected_currency ~ '^[A-Z]{3}$'",
            name=op.f("ck_uvse_finance_provider_statement_result_expected_currency"),
        ),
        sa.CheckConstraint(
            "expected_direction IS NULL OR expected_direction IN ('debit','credit')",
            name=op.f("ck_uvse_finance_provider_statement_result_expected_direction"),
        ),
        sa.ForeignKeyConstraint(
            ["run_id"],
            ["uvse_finance_provider_statement_run.id"],
            ondelete="RESTRICT",
            name=op.f(
                "fk_uvse_finance_provider_statement_result_run_id_uvse_finance_provider_statement_run"
            ),
        ),
        sa.ForeignKeyConstraint(
            ["statement_line_id"],
            ["uvse_finance_provider_statement_line.id"],
            ondelete="RESTRICT",
            name=op.f(
                "fk_uvse_finance_provider_statement_result_statement_line_id_uvse_finance_provider_statement_line"
            ),
        ),
        sa.ForeignKeyConstraint(
            ["duplicate_of_line_id"],
            ["uvse_finance_provider_statement_line.id"],
            ondelete="RESTRICT",
            name=op.f(
                "fk_uvse_finance_provider_statement_result_duplicate_of_line_id_uvse_finance_provider_statement_line"
            ),
        ),
        sa.ForeignKeyConstraint(
            ["journal_batch_id"],
            ["uvse_finance_journal_batch.id"],
            ondelete="RESTRICT",
            name=op.f(
                "fk_uvse_finance_provider_statement_result_journal_batch_id_uvse_finance_journal_batch"
            ),
        ),
        sa.ForeignKeyConstraint(
            ["deposit_intent_id"],
            ["uvse_finance_deposit_intent.id"],
            ondelete="RESTRICT",
            name=op.f(
                "fk_uvse_finance_provider_statement_result_deposit_intent_id_uvse_finance_deposit_intent"
            ),
        ),
        sa.ForeignKeyConstraint(
            ["payout_intent_id"],
            ["uvse_finance_payout_intent.id"],
            ondelete="RESTRICT",
            name=op.f(
                "fk_uvse_finance_provider_statement_result_payout_intent_id_uvse_finance_payout_intent"
            ),
        ),
        sa.ForeignKeyConstraint(
            ["payout_reversal_intent_id"],
            ["uvse_finance_payout_reversal_intent.id"],
            ondelete="RESTRICT",
            name=op.f(
                "fk_uvse_finance_provider_statement_result_payout_reversal_intent_id_uvse_finance_payout_reversal_intent"
            ),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_uvse_finance_provider_statement_result")),
        sa.UniqueConstraint("run_id", "statement_line_id", name="uq_finance_statement_run_line"),
    )
    op.create_index(
        "ix_finance_statement_result_outcome",
        "uvse_finance_provider_statement_result",
        ["outcome", "evaluated_at"],
    )

    op.execute(
        sa.text(
            f"""CREATE FUNCTION {_TRIGGER_FUNCTION}() RETURNS trigger
            LANGUAGE plpgsql AS $$
            BEGIN
                RAISE EXCEPTION 'finance provider statement evidence is append-only';
            END;
            $$"""
        )
    )
    for table in _TABLES:
        op.execute(
            sa.text(
                f"CREATE TRIGGER {table}_append_only BEFORE UPDATE OR DELETE ON {table} "
                f"FOR EACH ROW EXECUTE FUNCTION {_TRIGGER_FUNCTION}()"
            )
        )
        op.execute(
            sa.text(
                f"CREATE TRIGGER {table}_append_only_truncate BEFORE TRUNCATE ON {table} "
                f"FOR EACH STATEMENT EXECUTE FUNCTION {_TRIGGER_FUNCTION}()"
            )
        )


def downgrade() -> None:
    has_evidence = any(
        op.get_bind().scalar(sa.text(f"SELECT EXISTS (SELECT 1 FROM {table})")) for table in _TABLES
    )
    if has_evidence:
        raise RuntimeError("Provider statement reconciliation evidence must be retained")
    for table in _TABLES:
        op.execute(sa.text(f"DROP TRIGGER {table}_append_only_truncate ON {table}"))
        op.execute(sa.text(f"DROP TRIGGER {table}_append_only ON {table}"))
    op.execute(sa.text(f"DROP FUNCTION {_TRIGGER_FUNCTION}()"))
    op.drop_index(
        "ix_finance_statement_result_outcome",
        table_name="uvse_finance_provider_statement_result",
    )
    op.drop_table("uvse_finance_provider_statement_result")
    op.drop_index(
        "ix_finance_statement_run_created",
        table_name="uvse_finance_provider_statement_run",
    )
    op.drop_table("uvse_finance_provider_statement_run")
    op.drop_table("uvse_finance_provider_statement_reference")
    op.drop_index(
        "ix_finance_statement_line_reference",
        table_name="uvse_finance_provider_statement_line",
    )
    op.drop_table("uvse_finance_provider_statement_line")
    op.drop_index(
        "ix_finance_provider_statement_window",
        table_name="uvse_finance_provider_statement_batch",
    )
    op.drop_table("uvse_finance_provider_statement_batch")
