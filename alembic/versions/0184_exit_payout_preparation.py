"""Bind a prepared B2C intent to its approved former-member payout and reservation."""

import sqlalchemy as sa

from alembic import op

revision: str = "0184_exit_payout_preparation"
down_revision: str | None = "0183_exit_credit_reservation"
branch_labels: str | tuple[str, ...] | None = None
depends_on: str | tuple[str, ...] | None = None

_INTENT = "uvse_finance_payout_intent"
_EXTERNAL_REFERENCES = (
    "uvse_finance_provider_event",
    "uvse_finance_status_query",
    "uvse_finance_payout_reversal_intent",
    "uvse_finance_provider_statement_result",
    "uvse_finance_provider_correction",
)
_STATE = "'ready','dispatching','processing','needs_reconciliation','settled','failed','cancelled'"
_AFTER_DISPATCH = "'dispatching','processing','needs_reconciliation','settled','failed'"


def _states(*, allow_preparation: bool) -> None:
    state = op.f("ck_uvse_finance_payout_intent_state")
    dispatch = op.f("ck_uvse_finance_payout_intent_dispatch_state")
    # 0027 named these checks before applying the shared naming convention.
    # Locate both by their withdrawal states, including PostgreSQL-truncated names.
    op.execute("""
        DO $$
        DECLARE names text[]; constraint_name text;
        BEGIN
            SELECT array_agg(conname) INTO names FROM pg_constraint
            WHERE conrelid = 'uvse_finance_payout_intent'::regclass AND contype = 'c'
                AND pg_get_constraintdef(oid) LIKE '%''ready''%'
                AND pg_get_constraintdef(oid) LIKE '%''needs_reconciliation''%';
            IF cardinality(names) IS DISTINCT FROM 2 THEN
                RAISE EXCEPTION 'Expected existing payout intent state and dispatch checks';
            END IF;
            FOREACH constraint_name IN ARRAY names LOOP
                EXECUTE format('ALTER TABLE uvse_finance_payout_intent DROP CONSTRAINT %I', constraint_name);
            END LOOP;
        END;
        $$;
    """)
    prepared = "'prepared'," if allow_preparation else ""
    op.create_check_constraint(state, _INTENT, f"state IN ({prepared}{_STATE})")
    op.create_check_constraint(
        dispatch,
        _INTENT,
        f"(state IN ({prepared}'ready','cancelled') AND dispatch_attempts = 0 AND dispatch_started_at IS NULL) "
        f"OR (state IN ({_AFTER_DISPATCH}) AND dispatch_attempts = 1 AND dispatch_started_at IS NOT NULL)",
    )


def upgrade() -> None:
    op.add_column(_INTENT, sa.Column("exit_payout_case_id", sa.Uuid(), nullable=True))
    op.add_column(_INTENT, sa.Column("exit_payout_hold_id", sa.Uuid(), nullable=True))
    op.alter_column(_INTENT, "request_id", existing_type=sa.Uuid(), nullable=True)
    op.create_foreign_key(
        "fk_finance_payout_intent_exit_review",
        _INTENT,
        "uvse_finance_exit_payout_review",
        ["exit_payout_case_id"],
        ["case_id"],
        ondelete="RESTRICT",
    )
    op.create_foreign_key(
        "fk_finance_payout_intent_exit_hold",
        _INTENT,
        "uvse_finance_hold",
        ["exit_payout_hold_id"],
        ["id"],
        ondelete="RESTRICT",
    )
    op.create_unique_constraint(
        "uq_finance_payout_intent_exit_case", _INTENT, ["exit_payout_case_id"]
    )
    op.create_unique_constraint(
        "uq_finance_payout_intent_exit_hold", _INTENT, ["exit_payout_hold_id"]
    )
    _states(allow_preparation=True)
    op.create_check_constraint(
        op.f("ck_uvse_finance_payout_intent_source"),
        _INTENT,
        "(request_id IS NOT NULL AND exit_payout_case_id IS NULL AND exit_payout_hold_id IS NULL "
        "AND state <> 'prepared') OR (request_id IS NULL AND exit_payout_case_id IS NOT NULL "
        "AND exit_payout_hold_id IS NOT NULL AND state = 'prepared' AND revision = 1 "
        "AND originator_conversation_id IS NULL AND conversation_id IS NULL "
        "AND provider_receipt_id IS NULL AND failure_code IS NULL AND settled_audit_id IS NULL)",
    )
    op.execute("""
        CREATE FUNCTION uvse_guard_exit_payout_preparation() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP = 'UPDATE' THEN
                IF NEW.exit_payout_case_id IS NOT NULL OR OLD.exit_payout_case_id IS NOT NULL THEN
                    RAISE EXCEPTION 'Prepared late-credit payout evidence is immutable'
                        USING ERRCODE = '23514', CONSTRAINT = 'exit_payout_preparation_immutable';
                END IF;
                RETURN NEW;
            END IF;
            IF NEW.exit_payout_case_id IS NULL THEN
                RETURN NEW;
            END IF;
            PERFORM 1 FROM uvse_finance_exit_payout_case payout
            JOIN uvse_finance_exit_payout_review review ON review.case_id = payout.id
                AND review.decision = 'approved' AND review.review_audit_id = NEW.created_audit_id
            JOIN uvse_finance_member_exit_completion completed ON completed.case_id = payout.completion_id
                AND completed.wallet_id = payout.source_wallet_id
            JOIN uvse_identity member ON member.id = completed.member_id AND member.status = 'closed'
            JOIN uvse_finance_wallet wallet ON wallet.id = completed.wallet_id
                AND wallet.identity_id = member.id AND wallet.purpose = 'personal'
                AND wallet.state = 'active' AND wallet.currency = 'KES'
            JOIN uvse_finance_wallet_balance balance ON balance.wallet_id = wallet.id
                AND balance.held_minor = payout.gross_minor AND balance.posted_minor >= payout.gross_minor
            JOIN uvse_finance_hold reservation ON reservation.id = NEW.exit_payout_hold_id
                AND reservation.wallet_id = wallet.id AND reservation.source_id = payout.id
                AND reservation.source_type = 'finance_exit_payout_case'
                AND reservation.state = 'active' AND reservation.expires_at IS NULL
                AND reservation.amount_minor = payout.gross_minor
            JOIN uvse_finance_withdrawal_destination destination ON destination.id = payout.destination_id
                AND destination.wallet_id = wallet.id AND destination.verified_at <= completed.completed_at
                AND destination.revoked_at IS NULL
            WHERE payout.id = NEW.exit_payout_case_id
                AND payout.destination_ciphertext = NEW.recipient_ciphertext
                AND review.decided_at <= reservation.created_at AND reservation.created_at <= NEW.created_at
                AND NEW.created_at <= clock_timestamp()
                AND uvse_exit_payout_credit(payout.completion_id, payout.credit_entry_id) = payout.gross_minor
                AND NOT EXISTS (
                    SELECT 1 FROM uvse_finance_exit_payout_case replacement
                    WHERE replacement.replaces_case_id = payout.id
                )
            FOR SHARE OF wallet, balance, reservation, destination NOWAIT;
            IF NOT FOUND THEN
                RAISE EXCEPTION 'Late-credit payout preparation requires exact reserved approval'
                    USING ERRCODE = '23514', CONSTRAINT = 'exit_payout_preparation_evidence';
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE TRIGGER exit_payout_preparation_evidence BEFORE INSERT OR UPDATE ON uvse_finance_payout_intent
            FOR EACH ROW EXECUTE FUNCTION uvse_guard_exit_payout_preparation();

        CREATE FUNCTION uvse_guard_prepared_payout_external_reference() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF NEW.payout_intent_id IS NOT NULL AND NOT EXISTS (
                SELECT 1 FROM uvse_finance_payout_intent
                WHERE id = NEW.payout_intent_id AND request_id IS NOT NULL
            ) THEN
                RAISE EXCEPTION 'Provider activity requires an ordinary payout intent'
                    USING ERRCODE = '23514', CONSTRAINT = 'exit_payout_external_activity_unavailable';
            END IF;
            RETURN NEW;
        END;
        $$;
    """)
    for table in _EXTERNAL_REFERENCES:
        op.execute(f"""
            CREATE TRIGGER exit_payout_external_activity_unavailable BEFORE INSERT OR UPDATE OF payout_intent_id
            ON {table} FOR EACH ROW EXECUTE FUNCTION uvse_guard_prepared_payout_external_reference()
        """)


def downgrade() -> None:
    op.execute(f"LOCK TABLE {_INTENT} IN ACCESS EXCLUSIVE MODE")
    op.execute(f"""
        DO $$ BEGIN
            IF EXISTS (SELECT 1 FROM {_INTENT} WHERE exit_payout_case_id IS NOT NULL) THEN
                RAISE EXCEPTION 'Retain prepared late-credit payout evidence before downgrade';
            END IF;
        END; $$;
    """)
    for table in _EXTERNAL_REFERENCES:
        op.execute(f"DROP TRIGGER exit_payout_external_activity_unavailable ON {table}")
    op.execute("DROP FUNCTION uvse_guard_prepared_payout_external_reference()")
    op.execute(f"DROP TRIGGER exit_payout_preparation_evidence ON {_INTENT}")
    op.execute("DROP FUNCTION uvse_guard_exit_payout_preparation()")
    op.drop_constraint(op.f("ck_uvse_finance_payout_intent_source"), _INTENT, type_="check")
    _states(allow_preparation=False)
    op.drop_constraint("uq_finance_payout_intent_exit_case", _INTENT, type_="unique")
    op.drop_constraint("uq_finance_payout_intent_exit_hold", _INTENT, type_="unique")
    op.drop_constraint("fk_finance_payout_intent_exit_review", _INTENT, type_="foreignkey")
    op.drop_constraint("fk_finance_payout_intent_exit_hold", _INTENT, type_="foreignkey")
    op.drop_column(_INTENT, "exit_payout_hold_id")
    op.drop_column(_INTENT, "exit_payout_case_id")
    op.alter_column(_INTENT, "request_id", existing_type=sa.Uuid(), nullable=False)
