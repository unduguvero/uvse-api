"""Prove post-exit credits under wallet custody and fence new ordinary reversals."""

import sqlalchemy as sa

from alembic import op

revision: str = "0182_exit_credit_origin"
down_revision: str | None = "0181_exit_wallet_fence"
branch_labels: str | tuple[str, ...] | None = None
depends_on: str | tuple[str, ...] | None = None

_ENTRY = "uvse_finance_journal_entry"
_COMPLETION = "uvse_finance_member_exit_completion"
_ORIGIN_CHECK = "ck_uvse_finance_journal_entry_exit_credit_origin"
_ORIGIN_FK = "fk_finance_journal_exit_credit_completion"


def _set_credit_proof(*, include_origin: bool) -> None:
    # Unstamped entries predate this migration. Preserve their existing strict ordering proof.
    legacy = (
        "batch.posted_at > completed.completed_at AND batch.created_at > completed.completed_at"
    )
    credit_order = (
        "entry.post_exit_case_id = completed.case_id "
        f"OR (entry.exit_credit_checked_at IS NULL AND {legacy})"
        if include_origin
        else legacy
    )
    op.execute(f"""
        CREATE OR REPLACE FUNCTION uvse_exit_payout_credit(exit_id uuid, credit_id uuid)
        RETURNS bigint LANGUAGE sql STABLE AS $$
            SELECT entry.amount_minor
            FROM uvse_finance_member_exit_completion completed
            JOIN uvse_identity owner ON owner.id = completed.member_id AND owner.status = 'closed'
            JOIN uvse_finance_wallet wallet ON wallet.id = completed.wallet_id
                AND wallet.identity_id = owner.id AND wallet.organization_id IS NULL
                AND wallet.purpose = 'personal' AND wallet.state = 'active' AND wallet.currency = 'KES'
            JOIN uvse_finance_account account ON account.id = wallet.ledger_account_id
                AND account.code = concat_ws(':', 'wallet', 'identity', owner.id, 'personal')
                AND account.currency = 'KES' AND account.account_type = 'liability'
                AND account.normal_side = 'credit'
            JOIN uvse_finance_journal_entry entry ON entry.account_id = account.id
                AND entry.id = credit_id AND entry.direction = 'credit' AND entry.currency = 'KES'
            JOIN uvse_finance_journal_batch batch ON batch.id = entry.journal_batch_id
                AND ({credit_order})
            WHERE completed.case_id = exit_id AND (
                EXISTS (
                    SELECT 1 FROM uvse_finance_transfer_dispute_settlement settlement
                    JOIN LATERAL uvse_finance_transfer_dispute_provenance(settlement.dispute_id) proof
                        ON proof.source_wallet_id = wallet.id AND proof.source_ledger_id = account.id
                        AND proof.sender_id = owner.id AND proof.settled_at <= completed.completed_at
                    JOIN uvse_finance_journal_batch original ON original.id = proof.original_batch_id
                    WHERE batch.source_type = 'finance.transfer.dispute_compensated'
                        AND batch.source_id = settlement.dispute_id
                        AND settlement.journal_batch_id = batch.id AND settlement.audit_id = batch.audit_record_id
                        AND settlement.amount_minor = entry.amount_minor
                        AND original.created_at <= completed.completed_at
                        AND original.posted_at <= completed.completed_at
                )
                OR EXISTS (
                    SELECT 1 FROM uvse_finance_provider_correction correction
                    JOIN uvse_finance_payout_intent intent ON intent.id = correction.payout_intent_id
                    JOIN uvse_finance_request withdrawal ON withdrawal.id = intent.request_id
                    JOIN uvse_finance_journal_batch original ON original.id = withdrawal.journal_batch_id
                    WHERE correction.kind = 'duplicate_internal_posting' AND correction.state = 'applied'
                        AND correction.journal_batch_id = batch.id AND correction.decision_audit_id = batch.audit_record_id
                        AND batch.source_type = 'finance.withdrawal.duplicate_correction'
                        AND batch.source_id = original.id AND correction.duplicate_original_journal_id = original.id
                        AND withdrawal.operation = 'withdrawal' AND withdrawal.state = 'posted'
                        AND withdrawal.requester_id = owner.id AND withdrawal.source_wallet_id = wallet.id
                        AND withdrawal.total_debit_minor = entry.amount_minor
                        AND original.source_type = 'finance.withdrawal' AND original.source_id = withdrawal.id
                        AND original.audit_record_id = withdrawal.settled_audit_id
                        AND original.created_at <= completed.completed_at
                        AND original.posted_at <= completed.completed_at
                )
                OR EXISTS (
                    SELECT 1 FROM uvse_finance_provider_correction correction
                    JOIN uvse_finance_payout_reversal_intent reversal ON reversal.id = correction.reversal_intent_id
                        AND reversal.state = 'settled' AND reversal.journal_batch_id = batch.id
                        AND reversal.settled_audit_id = batch.audit_record_id
                        AND reversal.source_wallet_id = wallet.id AND reversal.member_id = owner.id
                        AND reversal.total_debit_minor = entry.amount_minor
                    JOIN uvse_finance_payout_reversal_event event ON event.id = correction.reversal_event_id
                        AND event.reversal_intent_id = reversal.id AND event.event_kind = 'result'
                        AND event.provider_receipt_id = reversal.provider_receipt_id
                        AND event.provider_key = reversal.provider_key
                    JOIN uvse_finance_payout_intent intent ON intent.id = reversal.payout_intent_id
                        AND intent.id = correction.payout_intent_id AND intent.state = 'settled'
                        AND intent.settled_at <= completed.completed_at
                    JOIN uvse_finance_request withdrawal ON withdrawal.id = reversal.request_id
                        AND withdrawal.id = intent.request_id AND withdrawal.requester_id = owner.id
                        AND withdrawal.source_wallet_id = wallet.id AND withdrawal.operation = 'withdrawal'
                        AND withdrawal.state = 'posted' AND withdrawal.total_debit_minor = entry.amount_minor
                    JOIN uvse_finance_journal_batch original ON original.id = withdrawal.journal_batch_id
                    JOIN uvse_audit_record approval ON approval.id = correction.decision_audit_id
                        AND approval.action = 'finance.provider_correction.applied'
                        AND approval.outcome = 'success' AND approval.resource_id = correction.id
                    JOIN uvse_audit_record settled ON settled.id = reversal.settled_audit_id
                        AND settled.request_id = approval.request_id AND settled.resource_id = reversal.id
                        AND settled.action = 'finance.withdrawal.reversal.settled'
                        AND settled.outcome = 'success'
                        AND settled.details ->> 'terms_sha256' = 'sha256:' || correction.terms_sha256
                    WHERE correction.kind = 'payout_reversal' AND correction.state = 'applied'
                        AND correction.journal_batch_id = batch.id
                        AND batch.source_type = 'finance.withdrawal.reversal' AND batch.source_id = reversal.id
                        AND original.source_type = 'finance.withdrawal' AND original.source_id = withdrawal.id
                        AND original.audit_record_id = withdrawal.settled_audit_id
                        AND original.created_at <= completed.completed_at AND original.posted_at <= completed.completed_at
                )
            );
        $$;
    """)


def upgrade() -> None:
    op.add_column(_ENTRY, sa.Column("exit_credit_checked_at", sa.DateTime(timezone=True)))
    op.add_column(_ENTRY, sa.Column("post_exit_case_id", sa.Uuid()))
    op.create_foreign_key(
        op.f(_ORIGIN_FK),
        _ENTRY,
        _COMPLETION,
        ["post_exit_case_id"],
        ["case_id"],
        ondelete="RESTRICT",
    )
    op.create_check_constraint(
        op.f(_ORIGIN_CHECK),
        _ENTRY,
        "post_exit_case_id IS NULL OR (exit_credit_checked_at IS NOT NULL AND direction = 'credit')",
    )
    op.execute("""
        CREATE FUNCTION uvse_stamp_exit_credit_origin() RETURNS trigger LANGUAGE plpgsql VOLATILE AS $$
        BEGIN
            -- This trigger runs after member_exit_wallet_journal, which locks the
            -- personal wallet and checks current custody. Discard caller input.
            NEW.exit_credit_checked_at := clock_timestamp();
            NEW.post_exit_case_id := NULL;
            IF NEW.direction = 'credit' THEN
                SELECT completed.case_id INTO NEW.post_exit_case_id
                FROM uvse_finance_wallet wallet
                JOIN uvse_finance_member_exit_completion completed ON completed.wallet_id = wallet.id
                WHERE wallet.ledger_account_id = NEW.account_id AND wallet.purpose = 'personal';
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE TRIGGER member_exit_wallet_journal_origin BEFORE INSERT ON uvse_finance_journal_entry
        FOR EACH ROW EXECUTE FUNCTION uvse_stamp_exit_credit_origin();

        CREATE FUNCTION uvse_member_exit_wallet_reversal() RETURNS trigger LANGUAGE plpgsql VOLATILE AS $$
        BEGIN
            IF TG_OP = 'UPDATE' AND
                (NEW.member_id, NEW.source_wallet_id, NEW.request_id, NEW.payout_intent_id)
                IS DISTINCT FROM (OLD.member_id, OLD.source_wallet_id, OLD.request_id, OLD.payout_intent_id)
            THEN
                RAISE EXCEPTION 'Reversal wallet and owner evidence is immutable'
                    USING ERRCODE = '23514', CONSTRAINT = 'member_exit_wallet_admission';
            END IF;
            IF TG_OP = 'INSERT' OR (NEW.state IN ('ready','dispatching') AND NEW.state IS DISTINCT FROM OLD.state) THEN
                PERFORM uvse_member_exit_wallet_admission(ARRAY[NEW.source_wallet_id], false);
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE TRIGGER member_exit_wallet_reversal BEFORE INSERT OR UPDATE OF
            state, member_id, source_wallet_id, request_id, payout_intent_id
        ON uvse_finance_payout_reversal_intent
        FOR EACH ROW EXECUTE FUNCTION uvse_member_exit_wallet_reversal();
    """)
    _set_credit_proof(include_origin=True)


def downgrade() -> None:
    op.execute(f"LOCK TABLE {_ENTRY} IN ACCESS EXCLUSIVE MODE")
    if op.get_bind().scalar(
        sa.text(f"SELECT EXISTS (SELECT 1 FROM {_ENTRY} WHERE post_exit_case_id IS NOT NULL)")
    ):
        raise RuntimeError("Retain the original custody of post-exit credits before downgrade")
    _set_credit_proof(include_origin=False)
    op.execute("DROP TRIGGER member_exit_wallet_reversal ON uvse_finance_payout_reversal_intent")
    op.execute("DROP FUNCTION uvse_member_exit_wallet_reversal()")
    op.execute(f"DROP TRIGGER member_exit_wallet_journal_origin ON {_ENTRY}")
    op.execute("DROP FUNCTION uvse_stamp_exit_credit_origin()")
    op.drop_constraint(op.f(_ORIGIN_CHECK), _ENTRY, type_="check")
    op.drop_constraint(op.f(_ORIGIN_FK), _ENTRY, type_="foreignkey")
    op.drop_column(_ENTRY, "post_exit_case_id")
    op.drop_column(_ENTRY, "exit_credit_checked_at")
