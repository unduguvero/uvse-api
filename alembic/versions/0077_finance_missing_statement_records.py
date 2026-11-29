"""Record settled internal finance records absent from provider statements."""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0077_finance_missing_stmt"
down_revision: str | None = "0076_provider_statement_recon"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TABLE = "uvse_finance_provider_statement_result"


def upgrade() -> None:
    op.drop_constraint(op.f("ck_uvse_finance_provider_statement_result_outcome"), _TABLE)
    op.drop_constraint(op.f("ck_uvse_finance_provider_statement_result_matched_intent"), _TABLE)
    op.drop_constraint(op.f("ck_uvse_finance_provider_statement_result_observed_amount"), _TABLE)

    op.alter_column(
        _TABLE,
        "statement_line_id",
        existing_type=sa.Uuid(),
        nullable=True,
    )
    op.alter_column(
        _TABLE,
        "observed_amount_minor",
        existing_type=sa.BigInteger(),
        nullable=True,
    )
    op.alter_column(
        _TABLE,
        "observed_currency",
        existing_type=sa.String(length=3),
        nullable=True,
    )
    op.alter_column(
        _TABLE,
        "observed_direction",
        existing_type=sa.String(length=8),
        nullable=True,
    )

    op.create_check_constraint(
        op.f("ck_uvse_finance_provider_statement_result_outcome"),
        _TABLE,
        "outcome IN ('matched','ledger_mismatch','unexpected_provider_success',"
        "'missing_internal_intent','duplicate_statement_reference','amount_mismatch',"
        "'currency_mismatch','direction_mismatch','missing_external_statement_record')",
    )
    op.create_check_constraint(
        op.f("ck_uvse_finance_provider_statement_result_matched_intent"),
        _TABLE,
        "(outcome IN ('matched','ledger_mismatch','unexpected_provider_success','amount_mismatch',"
        "'currency_mismatch','direction_mismatch','missing_external_statement_record') AND "
        "num_nonnulls(deposit_intent_id, payout_intent_id, payout_reversal_intent_id) = 1 "
        "AND expected_amount_minor IS NOT NULL AND expected_currency IS NOT NULL "
        "AND expected_direction IS NOT NULL) OR "
        "(outcome IN ('missing_internal_intent','duplicate_statement_reference') AND "
        "num_nonnulls(deposit_intent_id, payout_intent_id, payout_reversal_intent_id) = 0 "
        "AND expected_amount_minor IS NULL AND expected_currency IS NULL "
        "AND expected_direction IS NULL)",
    )
    op.create_check_constraint(
        op.f("ck_uvse_finance_provider_statement_result_observed_amount"),
        _TABLE,
        "(outcome = 'missing_external_statement_record' AND observed_amount_minor IS NULL) OR "
        "(outcome <> 'missing_external_statement_record' AND observed_amount_minor > 0)",
    )
    op.create_check_constraint(
        op.f("ck_uvse_finance_provider_statement_result_statement_source"),
        _TABLE,
        "(outcome = 'missing_external_statement_record' AND statement_line_id IS NULL) OR "
        "(outcome <> 'missing_external_statement_record' AND statement_line_id IS NOT NULL)",
    )
    op.create_check_constraint(
        op.f("ck_uvse_finance_provider_statement_result_observed_facts"),
        _TABLE,
        "(outcome = 'missing_external_statement_record' AND observed_currency IS NULL "
        "AND observed_direction IS NULL) OR "
        "(outcome <> 'missing_external_statement_record' AND observed_currency IS NOT NULL "
        "AND observed_direction IS NOT NULL)",
    )
    for name, intent_column in (
        ("uq_finance_statement_run_missing_deposit", "deposit_intent_id"),
        ("uq_finance_statement_run_missing_payout", "payout_intent_id"),
        ("uq_finance_statement_run_missing_reversal", "payout_reversal_intent_id"),
    ):
        op.create_index(
            name,
            _TABLE,
            ["run_id", intent_column],
            unique=True,
            postgresql_where=sa.text(
                f"outcome = 'missing_external_statement_record' AND {intent_column} IS NOT NULL"
            ),
        )


def downgrade() -> None:
    has_missing_record = op.get_bind().scalar(
        sa.text(
            f"SELECT EXISTS (SELECT 1 FROM {_TABLE} "
            "WHERE outcome = 'missing_external_statement_record')"
        )
    )
    if has_missing_record:
        raise RuntimeError("Provider statement missing-record findings are retained evidence")

    for name in (
        "uq_finance_statement_run_missing_deposit",
        "uq_finance_statement_run_missing_payout",
        "uq_finance_statement_run_missing_reversal",
    ):
        op.drop_index(name, table_name=_TABLE)
    op.drop_constraint(op.f("ck_uvse_finance_provider_statement_result_statement_source"), _TABLE)
    op.drop_constraint(op.f("ck_uvse_finance_provider_statement_result_observed_facts"), _TABLE)
    op.drop_constraint(op.f("ck_uvse_finance_provider_statement_result_outcome"), _TABLE)
    op.drop_constraint(op.f("ck_uvse_finance_provider_statement_result_matched_intent"), _TABLE)
    op.drop_constraint(op.f("ck_uvse_finance_provider_statement_result_observed_amount"), _TABLE)

    op.alter_column(
        _TABLE,
        "statement_line_id",
        existing_type=sa.Uuid(),
        nullable=False,
    )
    op.alter_column(
        _TABLE,
        "observed_amount_minor",
        existing_type=sa.BigInteger(),
        nullable=False,
    )
    op.alter_column(
        _TABLE,
        "observed_currency",
        existing_type=sa.String(length=3),
        nullable=False,
    )
    op.alter_column(
        _TABLE,
        "observed_direction",
        existing_type=sa.String(length=8),
        nullable=False,
    )

    op.create_check_constraint(
        op.f("ck_uvse_finance_provider_statement_result_outcome"),
        _TABLE,
        "outcome IN ('matched','ledger_mismatch','unexpected_provider_success',"
        "'missing_internal_intent','duplicate_statement_reference','amount_mismatch',"
        "'currency_mismatch','direction_mismatch')",
    )
    op.create_check_constraint(
        op.f("ck_uvse_finance_provider_statement_result_matched_intent"),
        _TABLE,
        "(outcome IN ('matched','ledger_mismatch','unexpected_provider_success','amount_mismatch',"
        "'currency_mismatch','direction_mismatch') AND "
        "num_nonnulls(deposit_intent_id, payout_intent_id, payout_reversal_intent_id) = 1 "
        "AND expected_amount_minor IS NOT NULL AND expected_currency IS NOT NULL "
        "AND expected_direction IS NOT NULL) OR "
        "(outcome IN ('missing_internal_intent','duplicate_statement_reference') AND "
        "num_nonnulls(deposit_intent_id, payout_intent_id, payout_reversal_intent_id) = 0 "
        "AND expected_amount_minor IS NULL AND expected_currency IS NULL "
        "AND expected_direction IS NULL)",
    )
    op.create_check_constraint(
        op.f("ck_uvse_finance_provider_statement_result_observed_amount"),
        _TABLE,
        "observed_amount_minor > 0",
    )
