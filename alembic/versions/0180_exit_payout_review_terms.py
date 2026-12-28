"""Require current financial terms when an exact late-credit approval is stored."""

from alembic import op

revision: str = "0180_exit_payout_review_terms"
down_revision: str | None = "0179_restrict_membership_expiry"
branch_labels: str | tuple[str, ...] | None = None
depends_on: str | tuple[str, ...] | None = None


def upgrade() -> None:
    op.execute("""
        CREATE FUNCTION uvse_exit_payout_review_terms_current() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE payout uvse_finance_exit_payout_case%ROWTYPE; checked_at timestamptz;
        BEGIN
            -- The existing review proof trigger runs first and locks the case.
            SELECT * INTO payout FROM uvse_finance_exit_payout_case WHERE id = NEW.case_id;
            -- Match the approval service's wallet, balance, destination, policy order.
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
                        AND NOT EXISTS (
                            SELECT 1 FROM uvse_finance_journal_entry entry
                            JOIN uvse_finance_journal_batch batch ON batch.id = entry.journal_batch_id
                            WHERE entry.account_id = wallet.ledger_account_id AND entry.direction = 'debit'
                                AND batch.created_at > completed.completed_at
                        )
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

        CREATE TRIGGER exit_payout_review_terms_current BEFORE INSERT ON uvse_finance_exit_payout_review
            FOR EACH ROW WHEN (NEW.decision = 'approved') EXECUTE FUNCTION uvse_exit_payout_review_terms_current();
    """)


def downgrade() -> None:
    op.execute("DROP TRIGGER exit_payout_review_terms_current ON uvse_finance_exit_payout_review")
    op.execute("DROP FUNCTION uvse_exit_payout_review_terms_current()")
