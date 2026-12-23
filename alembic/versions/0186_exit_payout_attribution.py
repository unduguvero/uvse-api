"""Keep other proved late-credit settlements out of a new credit's debit fence."""

from alembic import op

revision: str = "0186_exit_payout_attribution"
down_revision: str | None = "0185_exit_payout_settlement"
branch_labels: str | tuple[str, ...] | None = None
depends_on: str | tuple[str, ...] | None = None


def upgrade() -> None:
    op.execute("""
        CREATE FUNCTION uvse_exit_payout_has_unattributed_debit(exit_id uuid, candidate_credit_id uuid)
        RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT EXISTS (
                SELECT 1 FROM uvse_finance_member_exit_completion completed
                JOIN uvse_finance_wallet wallet ON wallet.id = completed.wallet_id
                JOIN uvse_finance_journal_entry debit ON debit.account_id = wallet.ledger_account_id
                    AND debit.direction = 'debit'
                -- The admission stamp records order under the wallet lock for new postings.
                JOIN uvse_finance_journal_batch batch ON batch.id = debit.journal_batch_id
                    AND coalesce(debit.exit_credit_checked_at, batch.created_at) > completed.completed_at
                WHERE completed.case_id = $1 AND NOT EXISTS (
                    SELECT 1
                    FROM uvse_finance_exit_payout_case paid_case
                    JOIN uvse_finance_payout_intent intent ON intent.exit_payout_case_id = paid_case.id
                        AND intent.state = 'settled' AND intent.settled_audit_id = batch.audit_record_id
                        AND intent.settled_at = batch.posted_at
                    JOIN uvse_finance_exit_payout_settlement proof ON proof.intent_id = intent.id
                        AND proof.audit_id = batch.audit_record_id AND proof.confirmed_at = batch.posted_at
                        AND proof.principal_minor = paid_case.principal_minor
                        AND proof.originator_conversation_id = intent.originator_conversation_id
                        AND proof.conversation_id = intent.conversation_id
                    JOIN uvse_finance_provider_event event ON event.id = proof.provider_event_id
                        AND event.payout_intent_id = intent.id AND event.audit_record_id = proof.audit_id
                        AND event.provider_key = intent.provider_key AND event.event_kind = 'result'
                        AND event.outcome_code = 'success' AND event.provider_receipt_id = intent.provider_receipt_id
                    JOIN uvse_finance_hold reserve ON reserve.id = intent.exit_payout_hold_id
                        AND reserve.state = 'consumed' AND reserve.source_type = 'finance_exit_payout_case'
                        AND reserve.source_id = paid_case.id AND reserve.wallet_id = wallet.id
                        AND reserve.amount_minor = debit.amount_minor
                    JOIN uvse_finance_journal_entry prior_credit ON prior_credit.id = paid_case.credit_entry_id
                        AND prior_credit.account_id = debit.account_id AND prior_credit.direction = 'credit'
                        AND prior_credit.currency = debit.currency AND prior_credit.amount_minor = debit.amount_minor
                    JOIN uvse_finance_journal_batch prior_batch ON prior_batch.id = prior_credit.journal_batch_id
                        AND coalesce(prior_credit.exit_credit_checked_at, prior_batch.created_at)
                            <= least(proof.confirmed_at, coalesce(debit.exit_credit_checked_at, batch.created_at))
                    WHERE batch.source_type = 'finance.exit.payout.settlement' AND batch.source_id = paid_case.id
                        AND paid_case.completion_id = completed.case_id AND paid_case.source_wallet_id = wallet.id
                        AND paid_case.credit_entry_id <> $2 AND paid_case.gross_minor = debit.amount_minor
                        AND uvse_exit_payout_credit(completed.case_id, paid_case.credit_entry_id) = debit.amount_minor
                )
            );
        $$;
    """)
    _replace_review_guard(
        "NOT uvse_exit_payout_has_unattributed_debit(completed.case_id, payout.credit_entry_id)"
    )


def _replace_review_guard(debit_check: str) -> None:
    op.execute(f"""
        CREATE OR REPLACE FUNCTION uvse_exit_payout_review_terms_current() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE payout uvse_finance_exit_payout_case%ROWTYPE; checked_at timestamptz;
        BEGIN
            -- Preserve the lock order and all other current-terms checks from 0180.
            SELECT * INTO payout FROM uvse_finance_exit_payout_case WHERE id = NEW.case_id;
            PERFORM 1 FROM uvse_finance_wallet WHERE id = payout.source_wallet_id FOR UPDATE NOWAIT;
            PERFORM 1 FROM uvse_finance_wallet_balance WHERE wallet_id = payout.source_wallet_id FOR UPDATE NOWAIT;
            PERFORM 1 FROM uvse_finance_withdrawal_destination WHERE id = payout.destination_id FOR SHARE NOWAIT;
            IF NOT pg_try_advisory_xact_lock_shared(438170112) THEN
                RAISE EXCEPTION 'Exit payout review policy is busy' USING ERRCODE = '55P03';
            END IF;
            checked_at := clock_timestamp();
            IF uvse_exit_payout_credit(payout.completion_id, payout.credit_entry_id) IS DISTINCT FROM payout.gross_minor
                OR NOT EXISTS (
                    SELECT 1 FROM uvse_finance_member_exit_completion completed
                    JOIN uvse_finance_wallet wallet ON wallet.id = completed.wallet_id
                    JOIN uvse_finance_wallet_balance balance ON balance.wallet_id = wallet.id
                    JOIN uvse_finance_withdrawal_destination destination ON destination.id = payout.destination_id
                        AND destination.wallet_id = wallet.id AND destination.revoked_at IS NULL
                        AND destination.verified_at <= completed.completed_at
                    WHERE completed.case_id = payout.completion_id AND wallet.id = payout.source_wallet_id
                        AND balance.posted_minor >= payout.gross_minor AND balance.held_minor = 0
                        AND ({debit_check})
                )
                OR payout.fee_policy_id IS DISTINCT FROM (
                    SELECT policy.id FROM uvse_finance_fee_policy policy
                    WHERE policy.policy_key = 'kes.withdrawal.platform' AND policy.state = 'published'
                        AND policy.effective_at <= checked_at
                    ORDER BY policy.version DESC LIMIT 1
                )
            THEN
                RAISE EXCEPTION 'Exit payout approval requires current exact financial terms'
                    USING ERRCODE = '23514', CONSTRAINT = 'exit_payout_review_current_financial_terms';
            END IF;
            RETURN NEW;
        END;
        $$;
    """)


def downgrade() -> None:
    _replace_review_guard("""
        NOT EXISTS (
            SELECT 1 FROM uvse_finance_journal_entry entry
            JOIN uvse_finance_journal_batch batch ON batch.id = entry.journal_batch_id
            WHERE entry.account_id = wallet.ledger_account_id AND entry.direction = 'debit'
                AND batch.created_at > completed.completed_at
        )
    """)
    op.execute("DROP FUNCTION uvse_exit_payout_has_unattributed_debit(uuid, uuid)")
