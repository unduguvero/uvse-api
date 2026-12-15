"""Retain exact B2C charge evidence and independently matched platform costs."""

import sqlalchemy as sa

from alembic import op

revision: str = "0167_provider_payout_costs"
down_revision: str | None = "0166_collective_residual_refund"
branch_labels: str | tuple[str, ...] | None = None
depends_on: str | tuple[str, ...] | None = None

_LINE = "uvse_finance_provider_statement_line"
_POSTING = "uvse_finance_provider_payout_cost_posting"
_JOURNAL = "uvse_finance_journal_batch"
_ENTRY = "uvse_finance_journal_entry"
_CHARGE_CHECK = "ck_uvse_finance_provider_statement_line_payout_charge"


def upgrade() -> None:
    op.add_column(_LINE, sa.Column("provider_charge_minor", sa.BigInteger(), nullable=True))
    op.add_column(_LINE, sa.Column("provider_charge_source", sa.String(24), nullable=True))
    op.create_check_constraint(
        op.f(_CHARGE_CHECK),
        _LINE,
        "(provider_charge_minor IS NULL AND provider_charge_source IS NULL) OR "
        "(provider_charge_minor IS NOT NULL AND provider_charge_minor > 0 "
        "AND provider_charge_source IS NOT NULL AND provider_charge_source = 'b2c_clearing' "
        "AND record_kind = 'payout' AND direction = 'debit' AND currency = 'KES')",
    )
    op.create_table(
        _POSTING,
        sa.Column("payout_intent_id", sa.Uuid(), nullable=False),
        sa.Column("statement_line_id", sa.Uuid(), nullable=False),
        sa.Column("journal_batch_id", sa.Uuid(), nullable=False),
        sa.Column("audit_record_id", sa.Uuid(), nullable=False),
        sa.Column("reviewer_session_id", sa.Uuid(), nullable=False),
        sa.ForeignKeyConstraint(
            ["payout_intent_id"], ["uvse_finance_payout_intent.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(["statement_line_id"], [f"{_LINE}.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["journal_batch_id"], [f"{_JOURNAL}.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["audit_record_id"], ["uvse_audit_record.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["reviewer_session_id"], ["uvse_session.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("payout_intent_id"),
        sa.UniqueConstraint("statement_line_id", name="uq_finance_provider_payout_cost_line"),
        sa.UniqueConstraint("journal_batch_id", name="uq_finance_provider_payout_cost_journal"),
        sa.UniqueConstraint("audit_record_id", name="uq_finance_provider_payout_cost_audit"),
    )
    op.execute(
        f"""
        CREATE FUNCTION uvse_provider_payout_original_journal_matches(
            payment_ref uuid, original_audit_ref uuid
        ) RETURNS boolean LANGUAGE sql STABLE AS $$
            WITH original AS (
                SELECT journal.id AS journal_id, wallet_ledger.id AS wallet_ledger_id,
                    clearing.id AS clearing_id, fee_income.id AS fee_income_id,
                    payment.total_debit_minor, payment.amount_minor, payment.platform_fee_minor
                FROM uvse_finance_request payment
                JOIN uvse_audit_record audit ON audit.id = payment.settled_audit_id
                JOIN {_JOURNAL} journal ON journal.id = payment.journal_batch_id
                JOIN uvse_finance_wallet wallet ON wallet.id = payment.source_wallet_id
                JOIN uvse_finance_account wallet_ledger ON wallet_ledger.id = wallet.ledger_account_id
                  AND (wallet_ledger.currency, wallet_ledger.account_type, wallet_ledger.normal_side)
                      = ('KES', 'liability', 'credit')
                JOIN uvse_finance_account clearing ON clearing.code = 'finance.mpesa.b2c_clearing'
                  AND (clearing.currency, clearing.account_type, clearing.normal_side)
                      = ('KES', 'asset', 'debit')
                LEFT JOIN uvse_finance_account fee_income ON fee_income.code = 'finance.withdrawal.fee_income'
                  AND (fee_income.currency, fee_income.account_type, fee_income.normal_side)
                      = ('KES', 'income', 'credit')
                WHERE payment.id = payment_ref AND payment.operation = 'withdrawal'
                  AND payment.state = 'posted' AND payment.currency = 'KES'
                  AND payment.total_debit_minor = payment.amount_minor + payment.platform_fee_minor
                  AND (payment.platform_fee_minor = 0 OR fee_income.id IS NOT NULL)
                  AND audit.id = original_audit_ref AND audit.actor_type = 'system'
                  AND audit.action = 'finance.withdrawal.settled' AND audit.outcome = 'success'
                  AND audit.resource_type = 'finance_request' AND audit.resource_id = payment.id
                  AND audit.scope_id IS NOT DISTINCT FROM payment.source_organization_id
                  AND journal.state = 'posted' AND journal.source_type = 'finance.withdrawal'
                  AND journal.source_id = payment.id AND journal.audit_record_id = audit.id
            ), expected AS (
                SELECT row_number() OVER (ORDER BY leg.account_id), leg.account_id,
                    leg.direction, leg.amount_minor, 'KES' AS currency
                FROM original,
                LATERAL (VALUES
                    (original.wallet_ledger_id, 'debit', original.total_debit_minor),
                    (original.clearing_id, 'credit', original.amount_minor),
                    (original.fee_income_id, 'credit', original.platform_fee_minor)
                ) leg(account_id, direction, amount_minor)
                WHERE leg.amount_minor > 0
            ), actual AS (
                SELECT entry.line_number, entry.account_id, entry.direction, entry.amount_minor, entry.currency
                FROM original
                JOIN {_ENTRY} entry ON entry.journal_batch_id = original.journal_id
            )
            SELECT EXISTS (SELECT 1 FROM original)
                AND NOT EXISTS (SELECT * FROM expected EXCEPT ALL SELECT * FROM actual)
                AND NOT EXISTS (SELECT * FROM actual EXCEPT ALL SELECT * FROM expected);
        $$;

        CREATE FUNCTION uvse_provider_payout_cost_journal_matches(
            batch_id uuid, payout_id uuid, review_id uuid, charge_minor bigint
        ) RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT EXISTS (
                SELECT 1 FROM {_JOURNAL} journal
                WHERE journal.id = batch_id AND journal.state = 'posted'
                  AND journal.audit_record_id = review_id AND journal.source_id = payout_id
                  AND journal.source_type = 'finance.provider_payout_cost'
                  AND (SELECT count(*) FROM {_ENTRY} entry WHERE entry.journal_batch_id = batch_id) = 2
                  AND NOT EXISTS (
                    SELECT 1 FROM {_ENTRY} entry
                    JOIN uvse_finance_wallet wallet ON wallet.ledger_account_id = entry.account_id
                    WHERE entry.journal_batch_id = batch_id
                  )
                  AND EXISTS (
                    SELECT 1 FROM {_ENTRY} entry
                    JOIN uvse_finance_account account ON account.id = entry.account_id
                    WHERE entry.journal_batch_id = batch_id AND entry.direction = 'debit'
                      AND entry.amount_minor = charge_minor AND entry.currency = 'KES'
                      AND account.code = 'finance.mpesa.b2c_provider_cost'
                      AND account.currency = 'KES' AND account.account_type = 'expense'
                      AND account.normal_side = 'debit'
                  )
                  AND EXISTS (
                    SELECT 1 FROM {_ENTRY} entry
                    JOIN uvse_finance_account account ON account.id = entry.account_id
                    WHERE entry.journal_batch_id = batch_id AND entry.direction = 'credit'
                      AND entry.amount_minor = charge_minor AND entry.currency = 'KES'
                      AND account.code = 'finance.mpesa.b2c_clearing'
                      AND account.currency = 'KES' AND account.account_type = 'asset'
                      AND account.normal_side = 'debit'
                  )
            );
        $$;

        CREATE FUNCTION uvse_guard_provider_payout_cost() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            PERFORM original.id
            FROM uvse_finance_payout_intent payout
            JOIN uvse_finance_request payment ON payment.id = payout.request_id
            JOIN {_JOURNAL} original ON original.id = payment.journal_batch_id
            WHERE payout.id = NEW.payout_intent_id
            FOR UPDATE OF original;
            IF NOT EXISTS (
                SELECT 1
                FROM {_LINE} line
                JOIN uvse_finance_provider_statement_batch batch ON batch.id = line.batch_id
                JOIN uvse_finance_payout_intent payout ON payout.id = NEW.payout_intent_id
                JOIN uvse_finance_request payment ON payment.id = payout.request_id
                JOIN uvse_finance_provider_statement_reference reference
                  ON reference.statement_line_id = line.id
                 AND reference.provider_key = batch.provider_key
                 AND reference.provider_reference = line.provider_reference
                JOIN uvse_finance_provider_statement_run run ON run.batch_id = batch.id
                JOIN uvse_finance_provider_statement_result result
                  ON result.run_id = run.id AND result.statement_line_id = line.id
                JOIN uvse_audit_record importer ON importer.id = batch.imported_audit_id
                JOIN uvse_audit_record reviewer ON reviewer.id = NEW.audit_record_id
                JOIN uvse_session login ON login.id = NEW.reviewer_session_id
                  AND login.user_id = reviewer.actor_id
                JOIN uvse_identity operator ON operator.id = login.user_id
                JOIN uvse_platform_grant grant_row ON grant_row.id = login.platform_grant_id
                  AND grant_row.user_id = login.user_id
                JOIN uvse_mfa_session_proof proof ON proof.session_id = login.id
                  AND proof.user_id = login.user_id
                JOIN uvse_mfa_factor factor ON factor.id = proof.factor_id
                  AND factor.user_id = login.user_id
                WHERE line.id = NEW.statement_line_id
                  AND batch.provider_key = 'mpesa_daraja_b2c'
                  AND line.record_kind = 'payout' AND line.currency = 'KES' AND line.direction = 'debit'
                  AND line.provider_charge_minor > 0 AND line.provider_charge_source = 'b2c_clearing'
                  AND line.occurred_at >= batch.window_start AND line.occurred_at < batch.window_end
                  AND payout.provider_key = batch.provider_key
                  AND payout.provider_receipt_id = line.provider_reference
                  AND payout.state = 'settled' AND payment.state = 'posted'
                  AND payment.operation = 'withdrawal' AND payment.currency = 'KES'
                  AND payment.amount_minor = line.amount_minor
                  AND result.outcome = 'matched' AND result.payout_intent_id = payout.id
                  AND result.journal_batch_id = payment.journal_batch_id
                  AND payout.settled_at = payment.settled_at
                  AND uvse_provider_payout_original_journal_matches(payment.id, payout.settled_audit_id)
                  AND importer.actor_type = 'user' AND importer.outcome = 'success'
                  AND importer.action = 'finance.provider_statement.imported'
                  AND importer.resource_type = 'finance_provider_statement'
                  AND importer.resource_id = batch.id AND importer.scope_id IS NULL
                  AND importer.details->>'purpose' = 'sandbox_statement'
                  AND reviewer.actor_type = 'user' AND reviewer.outcome = 'success'
                  AND reviewer.action = 'finance.provider_payout_cost.posted'
                  AND reviewer.resource_type = 'finance_provider_payout_cost'
                  AND reviewer.resource_id = line.id AND reviewer.scope_id IS NULL
                  AND reviewer.details->>'amount_minor' = CAST(line.provider_charge_minor AS text)
                  AND reviewer.details->>'terms_sha256' = concat('sha256:', line.normalized_sha256)
                  AND NOT uvse_finance_group_same_person(reviewer.actor_id, importer.actor_id)
                  AND NOT uvse_finance_group_same_person(reviewer.actor_id, payment.requester_id)
                  AND login.audience = 'admin' AND login.purpose = 'business' AND login.revoked_at IS NULL
                  AND login.created_at <= statement_timestamp() AND login.expires_at > statement_timestamp()
                  AND operator.status = 'active' AND operator.security_version = login.security_version
                  AND grant_row.status = 'active' AND grant_row.revoked_at IS NULL
                  AND grant_row.starts_at <= statement_timestamp()
                  AND (grant_row.expires_at IS NULL OR grant_row.expires_at > statement_timestamp())
                  AND proof.audience = 'admin' AND proof.method = 'totp'
                  AND proof.security_version = login.security_version
                  AND factor.state = 'verified' AND factor.revision = proof.factor_revision
                  AND proof.verified_at <= statement_timestamp()
                  AND proof.verified_at > statement_timestamp() - INTERVAL '5 minutes'
                  AND uvse_provider_payout_cost_journal_matches(
                    NEW.journal_batch_id, payout.id, reviewer.id, line.provider_charge_minor
                  )
            ) THEN
                RAISE EXCEPTION 'provider payout cost requires exact reconciled evidence and independent approval';
            END IF;
            RETURN NEW;
        END;
        $$;

        CREATE TRIGGER provider_payout_cost_validate BEFORE INSERT ON {_POSTING}
          FOR EACH ROW EXECUTE FUNCTION uvse_guard_provider_payout_cost();

        CREATE TRIGGER provider_payout_cost_append_only BEFORE UPDATE OR DELETE ON {_POSTING}
          FOR EACH ROW EXECUTE FUNCTION uvse_finance_provider_statement_append_only();

        CREATE TRIGGER provider_payout_cost_append_only_truncate BEFORE TRUNCATE ON {_POSTING}
          FOR EACH STATEMENT EXECUTE FUNCTION uvse_finance_provider_statement_append_only();

        CREATE FUNCTION uvse_require_provider_payout_cost_receipt(journal_ref uuid) RETURNS void
        LANGUAGE plpgsql AS $$
        BEGIN
            IF NOT EXISTS (
                SELECT 1
                FROM {_POSTING} posting
                JOIN {_LINE} line ON line.id = posting.statement_line_id
                WHERE posting.journal_batch_id = journal_ref
                  AND line.record_kind = 'payout' AND line.currency = 'KES' AND line.direction = 'debit'
                  AND line.provider_charge_minor > 0 AND line.provider_charge_source = 'b2c_clearing'
                  AND uvse_provider_payout_cost_journal_matches(
                    journal_ref, posting.payout_intent_id, posting.audit_record_id, line.provider_charge_minor
                  )
            ) THEN
                RAISE EXCEPTION 'provider payout cost journal requires an exact posting receipt'
                  USING ERRCODE = '23514';
            END IF;
        END;
        $$;

        CREATE FUNCTION uvse_guard_provider_payout_cost_journal() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            PERFORM uvse_require_provider_payout_cost_receipt(NEW.id);
            RETURN NEW;
        END;
        $$;

        CREATE FUNCTION uvse_guard_provider_payout_cost_entry() RETURNS trigger
        LANGUAGE plpgsql AS $$
        DECLARE
            journal_source text;
        BEGIN
            SELECT source_type INTO STRICT journal_source FROM {_JOURNAL}
            WHERE id = NEW.journal_batch_id;
            IF journal_source = 'finance.provider_payout_cost' THEN
                PERFORM uvse_require_provider_payout_cost_receipt(NEW.journal_batch_id);
            ELSIF EXISTS (
                SELECT 1 FROM uvse_finance_account account
                WHERE account.id = NEW.account_id AND account.code = 'finance.mpesa.b2c_provider_cost'
            ) THEN
                RAISE EXCEPTION 'provider payout cost expense account requires its dedicated journal'
                  USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;

        CREATE FUNCTION uvse_is_provider_payout_cost_entry(journal_ref uuid, account_ref uuid)
        RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT EXISTS (
                SELECT 1 FROM {_JOURNAL} journal
                WHERE journal.id = journal_ref AND journal.source_type = 'finance.provider_payout_cost'
            ) OR EXISTS (
                SELECT 1 FROM uvse_finance_account account
                WHERE account.id = account_ref AND account.code = 'finance.mpesa.b2c_provider_cost'
            );
        $$;

        CREATE CONSTRAINT TRIGGER provider_payout_cost_journal
          AFTER INSERT ON {_JOURNAL} DEFERRABLE INITIALLY DEFERRED
          FOR EACH ROW WHEN (NEW.source_type = 'finance.provider_payout_cost')
          EXECUTE FUNCTION uvse_guard_provider_payout_cost_journal();

        CREATE CONSTRAINT TRIGGER provider_payout_cost_entry
          AFTER INSERT ON {_ENTRY} DEFERRABLE INITIALLY DEFERRED
          FOR EACH ROW WHEN (uvse_is_provider_payout_cost_entry(NEW.journal_batch_id, NEW.account_id))
          EXECUTE FUNCTION uvse_guard_provider_payout_cost_entry();
        """
    )


def downgrade() -> None:
    op.execute(f"LOCK TABLE {_LINE}, {_POSTING} IN ACCESS EXCLUSIVE MODE")
    retained = op.get_bind().scalar(
        sa.text(
            f"SELECT EXISTS (SELECT 1 FROM {_LINE} WHERE provider_charge_minor IS NOT NULL) "
            f"OR EXISTS (SELECT 1 FROM {_POSTING})"
        )
    )
    if retained:
        raise RuntimeError("Provider payout cost evidence must be retained")
    op.execute(f"DROP TRIGGER provider_payout_cost_entry ON {_ENTRY}")
    op.execute(f"DROP TRIGGER provider_payout_cost_journal ON {_JOURNAL}")
    op.execute("DROP FUNCTION uvse_guard_provider_payout_cost_entry()")
    op.execute("DROP FUNCTION uvse_is_provider_payout_cost_entry(uuid, uuid)")
    op.execute("DROP FUNCTION uvse_guard_provider_payout_cost_journal()")
    op.execute("DROP FUNCTION uvse_require_provider_payout_cost_receipt(uuid)")
    op.drop_table(_POSTING)
    op.execute("DROP FUNCTION uvse_guard_provider_payout_cost()")
    op.execute("DROP FUNCTION uvse_provider_payout_cost_journal_matches(uuid, uuid, uuid, bigint)")
    op.execute("DROP FUNCTION uvse_provider_payout_original_journal_matches(uuid, uuid)")
    op.drop_constraint(op.f(_CHARGE_CHECK), _LINE, type_="check")
    op.drop_column(_LINE, "provider_charge_source")
    op.drop_column(_LINE, "provider_charge_minor")
