"""Fence one verified late-credit settlement and its exact closed-wallet debit."""

import sqlalchemy as sa

from alembic import op

revision: str = "0185_exit_payout_settlement"
down_revision: str | None = "0184_exit_payout_preparation"
branch_labels: str | tuple[str, ...] | None = None
depends_on: str | tuple[str, ...] | None = None

_TABLE = "uvse_finance_exit_payout_settlement"
_INTENT = "uvse_finance_payout_intent"
_ORDINARY = (
    "request_id IS NOT NULL AND exit_payout_case_id IS NULL AND exit_payout_hold_id IS NULL "
    "AND state <> 'prepared'"
)
_LATE = "request_id IS NULL AND exit_payout_case_id IS NOT NULL AND exit_payout_hold_id IS NOT NULL"
_PREPARED = (
    "state = 'prepared' AND revision = 1 AND originator_conversation_id IS NULL "
    "AND conversation_id IS NULL AND provider_receipt_id IS NULL "
    "AND failure_code IS NULL AND settled_audit_id IS NULL"
)
_SOURCE = "finance.exit.payout.settlement"


def _source_constraint(states: str) -> None:
    name = op.f("ck_uvse_finance_payout_intent_source")
    op.drop_constraint(name, _INTENT, type_="check")
    op.create_check_constraint(name, _INTENT, f"({_ORDINARY}) OR ({_LATE} AND ({states}))")


def upgrade() -> None:
    op.create_table(
        _TABLE,
        sa.Column("intent_id", sa.Uuid(), nullable=False),
        sa.Column("provider_event_id", sa.Uuid(), nullable=False),
        sa.Column("audit_id", sa.Uuid(), nullable=False),
        sa.Column("originator_conversation_id", sa.String(80), nullable=False),
        sa.Column("conversation_id", sa.String(80), nullable=False),
        sa.Column("principal_minor", sa.BigInteger(), nullable=False),
        sa.Column("posted_before_minor", sa.BigInteger(), nullable=False),
        sa.Column("confirmed_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("intent_id"),
        sa.ForeignKeyConstraint(["intent_id"], [_INTENT + ".id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(
            ["provider_event_id"], ["uvse_finance_provider_event.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(["audit_id"], ["uvse_audit_record.id"], ondelete="RESTRICT"),
        sa.UniqueConstraint("provider_event_id"),
        sa.UniqueConstraint("audit_id"),
        sa.CheckConstraint("principal_minor > 0 AND posted_before_minor > 0", name="amounts"),
    )
    _source_constraint(
        f"({_PREPARED}) OR (state IN ('dispatching','processing','needs_reconciliation','settled') "
        "AND revision > 1 AND (state = 'settled' OR (provider_receipt_id IS NULL AND "
        "settled_audit_id IS NULL)) AND (state NOT IN ('processing','settled') OR "
        "(originator_conversation_id IS NOT NULL AND conversation_id IS NOT NULL)))"
    )
    op.execute("""
        DROP TRIGGER exit_payout_preparation_evidence ON uvse_finance_payout_intent;
        CREATE TRIGGER exit_payout_preparation_evidence BEFORE INSERT ON uvse_finance_payout_intent
            FOR EACH ROW EXECUTE FUNCTION uvse_guard_exit_payout_preparation();

        CREATE FUNCTION uvse_guard_exit_payout_transition() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP = 'INSERT' THEN
                IF NEW.exit_payout_case_id IS NOT NULL AND NEW.state <> 'prepared' THEN
                    RAISE EXCEPTION 'A late-credit intent must begin prepared'
                        USING ERRCODE = '23514', CONSTRAINT = 'exit_payout_preparation_immutable';
                END IF;
                RETURN NEW;
            END IF;
            IF OLD.exit_payout_case_id IS NULL AND NEW.exit_payout_case_id IS NULL THEN
                RETURN NEW;
            END IF;
            IF OLD.exit_payout_case_id IS NULL OR
                (to_jsonb(NEW) - ARRAY['state','revision','dispatch_attempts','dispatch_started_at',
                    'originator_conversation_id','conversation_id','provider_receipt_id',
                    'failure_code','settled_audit_id','settled_at'])
                IS DISTINCT FROM
                (to_jsonb(OLD) - ARRAY['state','revision','dispatch_attempts','dispatch_started_at',
                    'originator_conversation_id','conversation_id','provider_receipt_id',
                    'failure_code','settled_audit_id','settled_at'])
                OR NEW.revision <> OLD.revision + 1 THEN
                RAISE EXCEPTION 'Late-credit intent snapshots are immutable'
                    USING ERRCODE = '23514', CONSTRAINT = 'exit_payout_preparation_immutable';
            END IF;

            IF OLD.state = 'prepared' AND NEW.state = 'dispatching'
                AND NEW.dispatch_started_at BETWEEN OLD.created_at AND clock_timestamp()
                AND NEW.originator_conversation_id IS NULL AND NEW.conversation_id IS NULL
                AND NEW.failure_code IS NULL THEN
                PERFORM 1 FROM uvse_finance_exit_payout_case payout
                JOIN uvse_finance_wallet wallet ON wallet.id = payout.source_wallet_id AND wallet.state = 'active'
                JOIN uvse_finance_wallet_balance balance ON balance.wallet_id = wallet.id
                    AND balance.held_minor = payout.gross_minor AND balance.posted_minor >= payout.gross_minor
                JOIN uvse_finance_hold hold ON hold.id = OLD.exit_payout_hold_id AND hold.state = 'active'
                JOIN uvse_finance_withdrawal_destination destination ON destination.id = payout.destination_id
                    AND destination.revoked_at IS NULL AND destination.wallet_id = wallet.id
                WHERE payout.id = OLD.exit_payout_case_id
                    AND uvse_exit_payout_credit(payout.completion_id, payout.credit_entry_id) = payout.gross_minor
                FOR SHARE OF wallet, balance, hold, destination NOWAIT;
                IF FOUND THEN RETURN NEW; END IF;
            ELSIF NEW.dispatch_started_at IS NOT DISTINCT FROM OLD.dispatch_started_at
                AND NEW.dispatch_attempts = OLD.dispatch_attempts THEN
                IF OLD.originator_conversation_id IS NULL AND OLD.conversation_id IS NULL
                    AND NEW.originator_conversation_id ~ '^[A-Za-z0-9_-]{1,80}$'
                    AND NEW.conversation_id ~ '^[A-Za-z0-9_-]{1,80}$'
                    AND ((OLD.state = 'dispatching' AND NEW.state = 'processing' AND NEW.failure_code IS NULL)
                        OR (OLD.state = 'needs_reconciliation' AND NEW.state = OLD.state
                            AND NEW.failure_code = OLD.failure_code)) THEN
                    RETURN NEW;
                ELSIF NEW.originator_conversation_id IS NOT DISTINCT FROM OLD.originator_conversation_id
                    AND NEW.conversation_id IS NOT DISTINCT FROM OLD.conversation_id THEN
                    IF OLD.state IN ('dispatching','processing') AND NEW.state = 'needs_reconciliation'
                        AND NEW.failure_code = 'exit_payout_ambiguous' THEN
                        RETURN NEW;
                    ELSIF OLD.state = 'processing' AND NEW.state = 'settled' AND NEW.failure_code IS NULL
                        AND EXISTS (
                            SELECT 1 FROM uvse_finance_exit_payout_settlement proof
                            JOIN uvse_finance_provider_event event ON event.id = proof.provider_event_id
                            WHERE proof.intent_id = OLD.id AND proof.audit_id = NEW.settled_audit_id
                                AND proof.confirmed_at = NEW.settled_at
                                AND event.provider_receipt_id = NEW.provider_receipt_id
                        ) THEN
                        RETURN NEW;
                    END IF;
                END IF;
            END IF;
            RAISE EXCEPTION 'Late-credit intent transition requires exact execution evidence'
                USING ERRCODE = '23514', CONSTRAINT = 'exit_payout_preparation_immutable';
        END;
        $$;
        CREATE TRIGGER exit_payout_transition BEFORE INSERT OR UPDATE ON uvse_finance_payout_intent
            FOR EACH ROW EXECUTE FUNCTION uvse_guard_exit_payout_transition();

        CREATE FUNCTION uvse_assert_exit_payout_transition_audit() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF NOT EXISTS (
                SELECT 1 FROM uvse_audit_record audit
                WHERE audit.actor_type = 'system' AND audit.actor_id IS NULL AND audit.scope_id IS NULL
                    AND audit.resource_type = 'finance_exit_payout_case' AND audit.resource_id = NEW.exit_payout_case_id
                    AND audit.action = 'finance.member_exit.payout_transitioned' AND audit.outcome = 'success'
                    AND audit.details = jsonb_build_object(
                        'previous_state', OLD.state, 'state', NEW.state, 'version', NEW.revision,
                        'reason_code', CASE WHEN OLD.state = 'prepared' THEN 'dispatch_claimed'
                            WHEN NEW.state = 'needs_reconciliation' AND NEW.state <> OLD.state THEN 'dispatch_uncertain'
                            ELSE 'provider_acceptance_recorded' END
                    )
            ) THEN
                RAISE EXCEPTION 'Late-credit dispatch transitions require immutable system audit'
                    USING ERRCODE = '23514', CONSTRAINT = 'exit_payout_transition_audit';
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE CONSTRAINT TRIGGER exit_payout_transition_audit AFTER UPDATE ON uvse_finance_payout_intent
            DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
            WHEN (NEW.exit_payout_case_id IS NOT NULL AND NEW.state <> 'settled')
            EXECUTE FUNCTION uvse_assert_exit_payout_transition_audit();

        -- Only a result event in the accepted late-credit state may use the common, unique
        -- provider receipt index. Status, reversal, statement and correction paths stay fenced.
        DROP TRIGGER exit_payout_external_activity_unavailable ON uvse_finance_provider_event;
        CREATE FUNCTION uvse_guard_exit_payout_result() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF NEW.payout_intent_id IS NOT NULL AND NOT EXISTS (
                SELECT 1 FROM uvse_finance_payout_intent intent WHERE intent.id = NEW.payout_intent_id
                    AND (intent.request_id IS NOT NULL OR (
                        intent.state = 'processing' AND intent.provider_key = NEW.provider_key
                        AND NEW.event_kind = 'result' AND NEW.outcome_code = 'success'
                        AND NEW.provider_receipt_id ~ '^[A-Za-z0-9_-]{1,40}$'
                    ))
            ) THEN
                RAISE EXCEPTION 'Provider activity requires an ordinary payout intent or accepted late-credit result'
                    USING ERRCODE = '23514', CONSTRAINT = 'exit_payout_external_activity_unavailable';
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE TRIGGER exit_payout_external_activity_unavailable BEFORE INSERT
            ON uvse_finance_provider_event FOR EACH ROW EXECUTE FUNCTION uvse_guard_exit_payout_result();

        CREATE FUNCTION uvse_assert_exit_payout_result_retained() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF EXISTS (
                SELECT 1 FROM uvse_finance_payout_intent intent
                WHERE intent.id = NEW.payout_intent_id AND intent.exit_payout_case_id IS NOT NULL
            ) AND NOT EXISTS (
                SELECT 1 FROM uvse_finance_exit_payout_settlement proof
                WHERE proof.provider_event_id = NEW.id AND proof.intent_id = NEW.payout_intent_id
            ) THEN
                RAISE EXCEPTION 'Retain an exact settled result for late-credit provider evidence'
                    USING ERRCODE = '23514', CONSTRAINT = 'exit_payout_settlement_proof';
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE CONSTRAINT TRIGGER exit_payout_result_retained AFTER INSERT ON uvse_finance_provider_event
            DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.payout_intent_id IS NOT NULL)
            EXECUTE FUNCTION uvse_assert_exit_payout_result_retained();

        CREATE FUNCTION uvse_validate_exit_payout_settlement() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            PERFORM 1 FROM uvse_finance_payout_intent intent
            JOIN uvse_finance_exit_payout_case payout ON payout.id = intent.exit_payout_case_id
            JOIN uvse_finance_member_exit_completion completed ON completed.case_id = payout.completion_id
                AND completed.wallet_id = payout.source_wallet_id
            JOIN uvse_finance_exit_payout_review review ON review.case_id = payout.id
                AND review.decision = 'approved' AND review.review_audit_id = intent.created_audit_id
            JOIN uvse_finance_wallet wallet ON wallet.id = completed.wallet_id AND wallet.state = 'active'
            JOIN uvse_finance_wallet_balance balance ON balance.wallet_id = wallet.id
                AND balance.held_minor = payout.gross_minor AND balance.posted_minor = NEW.posted_before_minor
            JOIN uvse_finance_hold hold ON hold.id = intent.exit_payout_hold_id AND hold.state = 'active'
                AND hold.wallet_id = wallet.id AND hold.source_type = 'finance_exit_payout_case'
                AND hold.source_id = payout.id AND hold.amount_minor = payout.gross_minor
            JOIN uvse_finance_provider_event event ON event.id = NEW.provider_event_id
                AND event.payout_intent_id = intent.id AND event.provider_key = intent.provider_key
                AND event.event_kind = 'result' AND event.outcome_code = 'success'
                AND event.provider_receipt_id IS NOT NULL AND event.audit_record_id = NEW.audit_id
            JOIN uvse_audit_record audit ON audit.id = NEW.audit_id AND audit.actor_type = 'system'
                AND audit.action = 'finance.member_exit.payout_settled'
                AND audit.resource_type = 'finance_exit_payout_case' AND audit.resource_id = payout.id
                AND audit.outcome = 'success' AND audit.scope_id IS NULL
            WHERE intent.id = NEW.intent_id AND intent.state = 'processing'
                AND intent.originator_conversation_id = NEW.originator_conversation_id
                AND intent.conversation_id = NEW.conversation_id AND payout.principal_minor = NEW.principal_minor
                AND NEW.posted_before_minor >= payout.gross_minor
                AND NEW.confirmed_at BETWEEN intent.dispatch_started_at AND clock_timestamp()
                AND uvse_exit_payout_credit(completed.case_id, payout.credit_entry_id) = payout.gross_minor
            FOR UPDATE OF intent, wallet, balance, hold;
            IF NOT FOUND THEN
                RAISE EXCEPTION 'Late-credit settlement requires exact accepted provider proof'
                    USING ERRCODE = '23514', CONSTRAINT = 'exit_payout_settlement_proof';
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE TRIGGER exit_payout_settlement_proof BEFORE INSERT ON uvse_finance_exit_payout_settlement
            FOR EACH ROW EXECUTE FUNCTION uvse_validate_exit_payout_settlement();
        CREATE TRIGGER exit_payout_settlement_immutable BEFORE UPDATE OR DELETE ON uvse_finance_exit_payout_settlement
            FOR EACH ROW EXECUTE FUNCTION uvse_reject_finance_decision_mutation();
        CREATE TRIGGER exit_payout_settlement_no_truncate BEFORE TRUNCATE ON uvse_finance_exit_payout_settlement
            FOR EACH STATEMENT EXECUTE FUNCTION uvse_reject_finance_decision_mutation();

        CREATE FUNCTION uvse_exit_payout_may_consume(hold_id uuid) RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT EXISTS (
                SELECT 1 FROM uvse_finance_payout_intent intent
                JOIN uvse_finance_exit_payout_settlement proof ON proof.intent_id = intent.id
                WHERE intent.exit_payout_hold_id = $1 AND intent.state = 'processing'
            );
        $$;
        DROP TRIGGER exit_payout_hold_retention ON uvse_finance_hold;
        CREATE TRIGGER exit_payout_hold_retention BEFORE INSERT OR DELETE ON uvse_finance_hold
            FOR EACH ROW EXECUTE FUNCTION uvse_retain_exit_payout_hold();
        CREATE TRIGGER exit_payout_hold_retention_update BEFORE UPDATE ON uvse_finance_hold
            FOR EACH ROW WHEN (NOT (
                OLD.source_type = 'finance_exit_payout_case' AND OLD.state = 'active'
                AND NEW.state = 'consumed'
                AND (to_jsonb(OLD) - ARRAY['state','finalized_at']) =
                    (to_jsonb(NEW) - ARRAY['state','finalized_at'])
                AND uvse_exit_payout_may_consume(OLD.id)
            )) EXECUTE FUNCTION uvse_retain_exit_payout_hold();

        CREATE FUNCTION uvse_exit_payout_may_reduce_held(wallet_id uuid, gross bigint, posted bigint)
        RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT EXISTS (
                SELECT 1 FROM uvse_finance_payout_intent intent
                JOIN uvse_finance_exit_payout_settlement proof ON proof.intent_id = intent.id
                JOIN uvse_finance_hold hold ON hold.id = intent.exit_payout_hold_id
                WHERE hold.wallet_id = $1 AND hold.amount_minor = $2 AND proof.posted_before_minor = $3
                    AND intent.state = 'processing'
            );
        $$;
        DROP TRIGGER exit_payout_projection_retention ON uvse_finance_wallet_balance;
        CREATE TRIGGER exit_payout_projection_retention BEFORE DELETE ON uvse_finance_wallet_balance
            FOR EACH ROW EXECUTE FUNCTION uvse_retain_exit_payout_projection();
        CREATE TRIGGER exit_payout_projection_retention_update
            BEFORE UPDATE OF wallet_id, held_minor, posted_minor ON uvse_finance_wallet_balance
            FOR EACH ROW WHEN (NOT (
                NEW.wallet_id = OLD.wallet_id AND OLD.held_minor > 0 AND NEW.held_minor = 0
                AND NEW.posted_minor = OLD.posted_minor
                AND uvse_exit_payout_may_reduce_held(OLD.wallet_id, OLD.held_minor, OLD.posted_minor)
            )) EXECUTE FUNCTION uvse_retain_exit_payout_projection();
    """)
    _journal_guards()


def _journal_guards() -> None:
    op.execute(f"""
        CREATE FUNCTION uvse_is_exit_payout_batch(batch_id uuid) RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT EXISTS (
                SELECT 1 FROM uvse_finance_journal_batch WHERE id = $1 AND source_type = '{_SOURCE}'
            );
        $$;
        DROP TRIGGER member_exit_wallet_journal ON uvse_finance_journal_entry;
        CREATE TRIGGER member_exit_wallet_journal BEFORE INSERT ON uvse_finance_journal_entry
            FOR EACH ROW WHEN (NOT uvse_is_exit_payout_batch(NEW.journal_batch_id))
            EXECUTE FUNCTION uvse_member_exit_wallet_write('journal');

        CREATE FUNCTION uvse_validate_exit_payout_batch() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF NOT EXISTS (
                SELECT 1 FROM uvse_finance_exit_payout_settlement proof
                JOIN uvse_finance_payout_intent intent ON intent.id = proof.intent_id
                WHERE intent.exit_payout_case_id = NEW.source_id AND intent.state = 'processing'
                    AND proof.audit_id = NEW.audit_record_id AND proof.confirmed_at = NEW.posted_at
            ) THEN
                RAISE EXCEPTION 'Late-credit journal requires exact provider proof'
                    USING ERRCODE = '23514', CONSTRAINT = 'exit_payout_settlement_journal';
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE TRIGGER exit_payout_settlement_batch BEFORE INSERT ON uvse_finance_journal_batch
            FOR EACH ROW WHEN (NEW.source_type = '{_SOURCE}') EXECUTE FUNCTION uvse_validate_exit_payout_batch();

        CREATE FUNCTION uvse_validate_exit_payout_line() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE wallet_ref uuid;
        BEGIN
            SELECT wallet.id INTO wallet_ref FROM uvse_finance_journal_batch batch
            JOIN uvse_finance_exit_payout_case payout ON payout.id = batch.source_id
            JOIN uvse_finance_payout_intent intent ON intent.exit_payout_case_id = payout.id
                AND intent.state = 'processing'
            JOIN uvse_finance_exit_payout_settlement proof ON proof.intent_id = intent.id
                AND proof.audit_id = batch.audit_record_id
            JOIN uvse_finance_hold hold ON hold.id = intent.exit_payout_hold_id AND hold.state = 'consumed'
            JOIN uvse_finance_wallet wallet ON wallet.id = payout.source_wallet_id
            JOIN uvse_finance_account account ON account.id = NEW.account_id
            WHERE batch.id = NEW.journal_batch_id AND NEW.currency = 'KES' AND account.currency = 'KES'
                AND (
                    (NEW.direction = 'debit' AND NEW.amount_minor = payout.gross_minor
                        AND account.id = wallet.ledger_account_id AND account.account_type = 'liability'
                        AND account.normal_side = 'credit' AND account.code =
                            concat_ws(':', 'wallet', 'identity', wallet.identity_id, 'personal'))
                    OR (NEW.direction = 'credit' AND NEW.amount_minor = payout.principal_minor
                        AND account.code = 'finance.mpesa.b2c_clearing'
                        AND account.account_type = 'asset' AND account.normal_side = 'debit')
                    OR (NEW.direction = 'credit' AND NEW.amount_minor = payout.fee_minor
                        AND account.code = 'finance.withdrawal.fee_income'
                        AND account.account_type = 'income' AND account.normal_side = 'credit')
                );
            IF NOT FOUND THEN
                RAISE EXCEPTION 'Late-credit journal requires the original wallet and exact principal and fee'
                    USING ERRCODE = '23514', CONSTRAINT = 'exit_payout_settlement_journal';
            END IF;
            PERFORM uvse_member_exit_wallet_admission(ARRAY[wallet_ref], true);
            RETURN NEW;
        END;
        $$;
        CREATE TRIGGER member_exit_wallet_journal_settlement BEFORE INSERT ON uvse_finance_journal_entry
            FOR EACH ROW WHEN (uvse_is_exit_payout_batch(NEW.journal_batch_id))
            EXECUTE FUNCTION uvse_validate_exit_payout_line();

        CREATE FUNCTION uvse_assert_exit_payout_settlement_complete() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF NOT EXISTS (
                SELECT 1 FROM uvse_finance_payout_intent intent
                JOIN uvse_finance_exit_payout_case payout ON payout.id = intent.exit_payout_case_id
                JOIN uvse_finance_hold hold ON hold.id = intent.exit_payout_hold_id AND hold.state = 'consumed'
                JOIN uvse_finance_wallet wallet ON wallet.id = payout.source_wallet_id
                JOIN uvse_finance_wallet_balance balance ON balance.wallet_id = wallet.id
                    AND balance.posted_minor = NEW.posted_before_minor - payout.gross_minor
                    AND balance.held_minor = 0
                JOIN uvse_finance_journal_batch batch ON batch.source_type = '{_SOURCE}'
                    AND batch.source_id = payout.id AND batch.audit_record_id = NEW.audit_id
                WHERE intent.id = NEW.intent_id AND intent.state = 'settled'
                    AND intent.settled_audit_id = NEW.audit_id AND intent.settled_at = NEW.confirmed_at
                    AND (
                        SELECT count(*) = CASE WHEN payout.fee_minor > 0 THEN 3 ELSE 2 END
                            AND count(*) FILTER (WHERE line.account_id = wallet.ledger_account_id) = 1
                            AND count(*) FILTER (WHERE account.code = 'finance.mpesa.b2c_clearing') = 1
                            AND count(*) FILTER (WHERE account.code = 'finance.withdrawal.fee_income') =
                                CASE WHEN payout.fee_minor > 0 THEN 1 ELSE 0 END
                        FROM uvse_finance_journal_entry line
                        JOIN uvse_finance_account account ON account.id = line.account_id
                        WHERE line.journal_batch_id = batch.id
                    )
            ) THEN
                RAISE EXCEPTION 'Late-credit settlement must atomically consume its hold and post exact lines'
                    USING ERRCODE = '23514', CONSTRAINT = 'exit_payout_settlement_complete';
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE CONSTRAINT TRIGGER exit_payout_settlement_complete AFTER INSERT ON uvse_finance_exit_payout_settlement
            DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION uvse_assert_exit_payout_settlement_complete();
    """)


def downgrade() -> None:
    op.execute("""
        LOCK TABLE uvse_finance_payout_intent, uvse_finance_exit_payout_settlement IN ACCESS EXCLUSIVE MODE;
        DO $$ BEGIN
            IF EXISTS (SELECT 1 FROM uvse_finance_exit_payout_settlement)
                OR EXISTS (SELECT 1 FROM uvse_finance_payout_intent
                    WHERE exit_payout_case_id IS NOT NULL AND state <> 'prepared') THEN
                RAISE EXCEPTION 'Retain late-credit payout execution evidence before downgrade';
            END IF;
        END; $$;
        DROP TRIGGER exit_payout_settlement_complete ON uvse_finance_exit_payout_settlement;
        DROP FUNCTION uvse_assert_exit_payout_settlement_complete();
        DROP TRIGGER member_exit_wallet_journal_settlement ON uvse_finance_journal_entry;
        DROP TRIGGER member_exit_wallet_journal ON uvse_finance_journal_entry;
        DROP FUNCTION uvse_validate_exit_payout_line();
        DROP FUNCTION uvse_is_exit_payout_batch(uuid);
        CREATE TRIGGER member_exit_wallet_journal BEFORE INSERT ON uvse_finance_journal_entry
            FOR EACH ROW EXECUTE FUNCTION uvse_member_exit_wallet_write('journal');
        DROP TRIGGER exit_payout_settlement_batch ON uvse_finance_journal_batch;
        DROP FUNCTION uvse_validate_exit_payout_batch();
        DROP TRIGGER exit_payout_projection_retention_update ON uvse_finance_wallet_balance;
        DROP TRIGGER exit_payout_projection_retention ON uvse_finance_wallet_balance;
        DROP FUNCTION uvse_exit_payout_may_reduce_held(uuid, bigint, bigint);
        CREATE TRIGGER exit_payout_projection_retention
            BEFORE UPDATE OF wallet_id, held_minor, posted_minor OR DELETE ON uvse_finance_wallet_balance
            FOR EACH ROW EXECUTE FUNCTION uvse_retain_exit_payout_projection();
        DROP TRIGGER exit_payout_hold_retention_update ON uvse_finance_hold;
        DROP TRIGGER exit_payout_hold_retention ON uvse_finance_hold;
        DROP FUNCTION uvse_exit_payout_may_consume(uuid);
        CREATE TRIGGER exit_payout_hold_retention BEFORE INSERT OR UPDATE OR DELETE ON uvse_finance_hold
            FOR EACH ROW EXECUTE FUNCTION uvse_retain_exit_payout_hold();
        DROP TRIGGER exit_payout_settlement_no_truncate ON uvse_finance_exit_payout_settlement;
        DROP TRIGGER exit_payout_settlement_immutable ON uvse_finance_exit_payout_settlement;
        DROP TRIGGER exit_payout_settlement_proof ON uvse_finance_exit_payout_settlement;
        DROP FUNCTION uvse_validate_exit_payout_settlement();
        DROP TRIGGER exit_payout_result_retained ON uvse_finance_provider_event;
        DROP FUNCTION uvse_assert_exit_payout_result_retained();
        DROP TRIGGER exit_payout_external_activity_unavailable ON uvse_finance_provider_event;
        DROP FUNCTION uvse_guard_exit_payout_result();
        CREATE TRIGGER exit_payout_external_activity_unavailable BEFORE INSERT OR UPDATE OF payout_intent_id
            ON uvse_finance_provider_event FOR EACH ROW EXECUTE FUNCTION uvse_guard_prepared_payout_external_reference();
        DROP TRIGGER exit_payout_transition_audit ON uvse_finance_payout_intent;
        DROP FUNCTION uvse_assert_exit_payout_transition_audit();
        DROP TRIGGER exit_payout_transition ON uvse_finance_payout_intent;
        DROP FUNCTION uvse_guard_exit_payout_transition();
        DROP TRIGGER exit_payout_preparation_evidence ON uvse_finance_payout_intent;
        CREATE TRIGGER exit_payout_preparation_evidence BEFORE INSERT OR UPDATE ON uvse_finance_payout_intent
            FOR EACH ROW EXECUTE FUNCTION uvse_guard_exit_payout_preparation();
    """)
    _source_constraint(_PREPARED)
    op.drop_table(_TABLE)
