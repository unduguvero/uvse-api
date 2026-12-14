"""Post exact collective-goal installment journals against dedicated custody."""

from uuid import UUID

import sqlalchemy as sa

from alembic import op

revision: str = "0129_collective_installment_post"
down_revision: str | None = "0123_collective_goal_custody"
branch_labels: str | tuple[str, ...] | None = None
depends_on: str | tuple[str, ...] | None = None

_TABLE = "uvse_finance_collective_installment_settlement"
_BATCH = "uvse_finance_journal_batch"
_ENTRY = "uvse_finance_journal_entry"
_REFUND = "uvse_finance_contribution_refund"
_SOURCE = "finance.collective_installment.posted"


def _reference(name: str, target: str, *, primary_key: bool = False) -> sa.Column[UUID]:
    return sa.Column(
        name,
        sa.Uuid(),
        sa.ForeignKey(target, ondelete="RESTRICT"),
        primary_key=primary_key,
        nullable=False,
    )


def upgrade() -> None:
    op.create_table(
        _TABLE,
        _reference(
            "installment_id",
            "uvse_finance_collective_installment_decision.installment_id",
            primary_key=True,
        ),
        _reference("cycle_id", "uvse_finance_contribution_cycle.id"),
        _reference("escrow_account_id", "uvse_finance_contribution_escrow.id"),
        _reference("beneficiary_wallet_id", "uvse_finance_wallet.id"),
        _reference("beneficiary_ledger_account_id", "uvse_finance_account.id"),
        sa.Column("amount_minor", sa.BigInteger(), nullable=False),
        _reference("audit_record_id", "uvse_audit_record.id"),
        _reference("journal_batch_id", f"{_BATCH}.id"),
        sa.Column("posted_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("amount_minor BETWEEN 1 AND 9223372036854775807", name="amount_minor"),
        sa.UniqueConstraint("audit_record_id", name="uq_collective_installment_settlement_audit"),
        sa.UniqueConstraint(
            "journal_batch_id", name="uq_collective_installment_settlement_journal"
        ),
    )
    op.create_index("ix_collective_installment_settlement_cycle", _TABLE, ["cycle_id"])
    op.execute(
        f"""
        CREATE FUNCTION uvse_require_collective_installment_journal(batch_ref uuid)
        RETURNS void LANGUAGE plpgsql AS $$
        DECLARE
            receipt {_TABLE}%ROWTYPE;
            request uvse_finance_collective_installment%ROWTYPE;
            approval uvse_finance_collective_installment_decision%ROWTYPE;
            plan uvse_finance_collective_goal_plan%ROWTYPE;
            cycle_row uvse_finance_contribution_cycle%ROWTYPE;
            source_ref uuid;
            clock_now timestamptz;
            digest_expected text;
        BEGIN
            -- After the goal lock, READ COMMITTED sees funding, settlements and refunds
            -- committed by the competing writer. A stale snapshot may not write here.
            IF current_setting('transaction_isolation') <> 'read committed' THEN
                RAISE EXCEPTION 'Collective settlement requires current custody visibility'
                    USING ERRCODE = '23514';
            END IF;
            SELECT * INTO receipt FROM {_TABLE} WHERE journal_batch_id = batch_ref;
            SELECT * INTO request FROM uvse_finance_collective_installment WHERE id = receipt.installment_id;
            SELECT * INTO approval FROM uvse_finance_collective_installment_decision
            WHERE installment_id = request.id;
            SELECT * INTO plan FROM uvse_finance_collective_goal_plan WHERE id = request.plan_id;
            IF plan.id IS NULL OR approval.decision IS DISTINCT FROM 'approve' THEN
                RAISE EXCEPTION 'Collective installment journal requires an exact approved settlement'
                    USING ERRCODE = '23514';
            END IF;
            PERFORM id FROM uvse_finance_contribution_program WHERE id = request.goal_id FOR UPDATE;
            SELECT * INTO cycle_row FROM uvse_finance_contribution_cycle
            WHERE id = receipt.cycle_id FOR UPDATE;
            SELECT account.id INTO source_ref
            FROM uvse_finance_contribution_escrow escrow
            JOIN uvse_finance_account account ON account.id = escrow.ledger_account_id
            WHERE escrow.id = receipt.escrow_account_id AND escrow.id = cycle_row.escrow_account_id
              AND escrow.goal_program_id = request.goal_id AND escrow.state = 'active'
              AND escrow.currency = 'KES' AND account.currency = 'KES' AND account.state = 'active'
              AND account.account_type = 'liability' AND account.normal_side = 'credit'
              AND account.code = 'finance:contribution:escrow:goal:' || request.goal_id::text;
            IF source_ref IS NULL OR cycle_row.program_id <> request.goal_id
                OR cycle_row.currency <> 'KES'
                OR cycle_row.state NOT IN ('active','completion_requested','release_pending','expired')
                OR EXISTS (
                    SELECT 1 FROM uvse_finance_contribution_cycle newer
                    WHERE newer.program_id = request.goal_id AND newer.cycle_number > cycle_row.cycle_number
                ) OR EXISTS (
                    SELECT 1 FROM {_REFUND} refund
                    JOIN uvse_finance_contribution_payment_allocation payment
                    ON payment.id = refund.payment_allocation_id
                    WHERE payment.cycle_id = cycle_row.id
                ) OR EXISTS (
                    SELECT 1 FROM uvse_finance_contribution_payment_allocation payment
                    WHERE payment.cycle_id = cycle_row.id
                      AND (payment.escrow_account_id <> receipt.escrow_account_id
                           OR payment.program_id <> request.goal_id)
                ) OR cycle_row.collected_minor IS DISTINCT FROM (
                    SELECT COALESCE(sum(amount_minor), 0)
                    FROM uvse_finance_contribution_payment_allocation WHERE cycle_id = cycle_row.id
                ) OR cycle_row.collected_minor < (
                    SELECT sum(amount_minor) FROM {_TABLE} WHERE cycle_id = cycle_row.id
                ) OR 0 > (
                    SELECT sum(CASE direction WHEN 'credit' THEN amount_minor ELSE -amount_minor END)
                    FROM uvse_finance_journal_entry WHERE account_id = source_ref
                ) THEN
                RAISE EXCEPTION 'Collective installment requires available dedicated custody'
                    USING ERRCODE = '23514';
            END IF;

            -- Match the current separation-of-duties facts used by the financial review.
            -- Fail on a competing person or assignment update rather than using stale links.
            PERFORM identity.id FROM uvse_identity identity
            WHERE identity.id IN (
                SELECT voter_id FROM uvse_finance_collective_goal_plan_vote WHERE plan_id = plan.id
                UNION SELECT unnest(ARRAY[
                    approval.reviewer_id, request.requester_id, plan.proposer_id, plan.beneficiary_identity_id
                ])
            )
            ORDER BY identity.id FOR SHARE NOWAIT;
            PERFORM id FROM uvse_admin_assignment WHERE id = approval.reviewer_assignment_id FOR SHARE NOWAIT;
            PERFORM id FROM uvse_finance_account
            WHERE id IN (source_ref, receipt.beneficiary_ledger_account_id)
            ORDER BY id FOR SHARE NOWAIT;
            PERFORM id FROM uvse_finance_wallet WHERE id = receipt.beneficiary_wallet_id FOR SHARE NOWAIT;
            clock_now := clock_timestamp();
            IF NOT uvse_collective_installment_plan_current(plan.id, clock_now)
                OR uvse_collective_installment_budget(request.goal_id, plan.id) > plan.budget_minor
                OR receipt.amount_minor <> request.amount_minor
                OR receipt.posted_at < approval.decided_at OR receipt.posted_at > clock_now
                OR uvse_collective_goal_same_person(approval.reviewer_id, request.requester_id)
                OR uvse_collective_goal_same_person(approval.reviewer_id, plan.proposer_id)
                OR uvse_collective_goal_same_person(approval.reviewer_id, plan.beneficiary_identity_id)
                OR EXISTS (
                    SELECT 1 FROM uvse_finance_collective_goal_plan_vote vote
                    WHERE vote.plan_id = plan.id AND uvse_collective_goal_same_person(vote.voter_id, approval.reviewer_id)
                ) OR NOT EXISTS (
                    SELECT 1 FROM uvse_executive_appointment seat
                    WHERE seat.id = request.requester_appointment_id AND seat.state = 'active'
                      AND seat.member_user_id = request.requester_id
                      AND seat.membership_id = request.requester_membership_id
                      AND seat.appointed_at <= clock_now
                      AND uvse_collective_goal_member(
                          seat.membership_id, seat.member_user_id, plan.organization_id,
                          plan.organization_kind, clock_now, false
                      )
                ) OR NOT EXISTS (
                    SELECT 1 FROM uvse_admin_assignment grant_row
                    JOIN uvse_identity identity ON identity.id = grant_row.user_id
                    WHERE grant_row.id = approval.reviewer_assignment_id AND identity.id = approval.reviewer_id
                      AND identity.status = 'active' AND identity.activated_at <= clock_now
                      AND grant_row.organization_id = plan.organization_id AND grant_row.scope_kind = plan.organization_kind
                      AND grant_row.role = CASE plan.organization_kind WHEN 'cbo' THEN 'cbo_admin' ELSE 'group_leader' END
                      AND grant_row.state = 'active' AND grant_row.starts_at <= clock_now
                      AND (grant_row.expires_at IS NULL OR grant_row.expires_at > clock_now)
                ) OR NOT EXISTS (
                    SELECT 1 FROM uvse_finance_wallet wallet
                    JOIN uvse_finance_account account ON account.id = wallet.ledger_account_id
                    WHERE wallet.id = receipt.beneficiary_wallet_id AND wallet.identity_id = plan.beneficiary_identity_id
                      AND wallet.purpose = 'personal' AND wallet.state = 'active' AND wallet.currency = 'KES'
                      AND wallet.organization_id IS NULL AND account.id = receipt.beneficiary_ledger_account_id
                      AND account.id <> source_ref AND account.state = 'active' AND account.currency = 'KES'
                      AND account.account_type = 'liability' AND account.normal_side = 'credit'
                      AND account.code = concat_ws(chr(58), 'wallet', 'identity', plan.beneficiary_identity_id::text, 'personal')
                ) THEN
                RAISE EXCEPTION 'Collective installment requires current approval and exact beneficiary'
                    USING ERRCODE = '23514';
            END IF;

            digest_expected := 'sha256:' || encode(sha256(convert_to(concat_ws(':',
                'uvse.collective.installment.settlement.v1', request.id, approval.audit_record_id,
                approval.reviewer_id, approval.reviewer_assignment_id, request.terms_digest,
                cycle_row.id, receipt.escrow_account_id, plan.beneficiary_identity_id,
                receipt.beneficiary_wallet_id, receipt.beneficiary_ledger_account_id, receipt.amount_minor
            ), 'UTF8')), 'hex');
            IF NOT EXISTS (
                SELECT 1 FROM {_BATCH} journal
                JOIN uvse_audit_record audit ON audit.id = journal.audit_record_id
                JOIN uvse_finance_journal_entry debit ON debit.journal_batch_id = journal.id
                JOIN uvse_finance_journal_entry credit ON credit.journal_batch_id = journal.id
                WHERE journal.id = batch_ref AND journal.source_id = request.id
                  AND journal.source_type = '{_SOURCE}' AND journal.state = 'posted'
                  AND journal.posted_at = receipt.posted_at AND audit.id = receipt.audit_record_id
                  AND audit.action = '{_SOURCE}' AND audit.actor_type = 'user'
                  AND audit.actor_id = approval.reviewer_id AND audit.scope_id = plan.organization_id
                  AND audit.resource_type = 'finance_collective_installment' AND audit.resource_id = request.id
                  AND audit.outcome = 'success' AND audit.details->>'terms_sha256' = digest_expected
                  AND audit.details->>'state' = 'posted' AND audit.details->'version' = to_jsonb(plan.revision)
                  AND audit.details->'amount_minor' = to_jsonb(receipt.amount_minor)
                  AND debit.direction = 'debit' AND debit.account_id = source_ref
                  AND credit.direction = 'credit' AND credit.account_id = receipt.beneficiary_ledger_account_id
                  AND debit.amount_minor = receipt.amount_minor AND credit.amount_minor = receipt.amount_minor
                  AND (SELECT count(*) FROM uvse_finance_journal_entry line WHERE line.journal_batch_id = batch_ref) = 2
            ) THEN
                RAISE EXCEPTION 'Collective installment requires exact immutable journal evidence'
                    USING ERRCODE = '23514';
            END IF;
        END;
        $$;

        CREATE FUNCTION uvse_collective_installment_settlement_guard()
        RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP <> 'INSERT' THEN
                RAISE EXCEPTION 'Collective installment settlement is immutable' USING ERRCODE = '23514';
            END IF;
            PERFORM uvse_require_collective_installment_journal(NEW.journal_batch_id);
            RETURN NEW;
        END;
        $$;

        CREATE FUNCTION uvse_collective_installment_batch_guard()
        RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            PERFORM uvse_require_collective_installment_journal(NEW.id);
            RETURN NEW;
        END;
        $$;

        CREATE FUNCTION uvse_is_collective_installment_batch(batch_ref uuid)
        RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT EXISTS (
                SELECT 1 FROM {_BATCH} batch WHERE batch.id = batch_ref AND batch.source_type = '{_SOURCE}'
            )
        $$;

        CREATE FUNCTION uvse_collective_installment_entry_guard()
        RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            PERFORM uvse_require_collective_installment_journal(NEW.journal_batch_id);
            RETURN NEW;
        END;
        $$;

        CREATE FUNCTION uvse_collective_installment_refund_fence()
        RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE
            goal_ref uuid;
            cycle_ref uuid;
        BEGIN
            SELECT escrow.goal_program_id, payment.cycle_id INTO goal_ref, cycle_ref
            FROM uvse_finance_contribution_payment_allocation payment
            JOIN uvse_finance_contribution_escrow escrow ON escrow.id = payment.escrow_account_id
            WHERE payment.id = NEW.payment_allocation_id AND escrow.goal_program_id IS NOT NULL;
            IF goal_ref IS NOT NULL THEN
                IF current_setting('transaction_isolation') <> 'read committed' THEN
                    RAISE EXCEPTION 'Collective refund requires current custody visibility' USING ERRCODE = '23514';
                END IF;
                PERFORM id FROM uvse_finance_contribution_program WHERE id = goal_ref FOR UPDATE;
                IF EXISTS (SELECT 1 FROM {_TABLE} WHERE cycle_id = cycle_ref) THEN
                    RAISE EXCEPTION 'Collective goal residual requires a case-specific settlement'
                        USING ERRCODE = '23514';
                END IF;
            END IF;
            RETURN NEW;
        END;
        $$;
        """
    )
    op.execute(
        f"CREATE TRIGGER collective_installment_receipt_check AFTER INSERT ON {_TABLE} "
        "FOR EACH ROW EXECUTE FUNCTION uvse_collective_installment_settlement_guard()"
    )
    op.execute(
        f"CREATE TRIGGER collective_installment_receipt_immutable BEFORE UPDATE OR DELETE ON {_TABLE} "
        "FOR EACH ROW EXECUTE FUNCTION uvse_collective_installment_settlement_guard()"
    )
    op.execute(
        f"CREATE TRIGGER collective_installment_receipt_retention BEFORE TRUNCATE ON {_TABLE} "
        "FOR EACH STATEMENT EXECUTE FUNCTION uvse_collective_installment_settlement_guard()"
    )
    op.execute(
        f"CREATE CONSTRAINT TRIGGER collective_installment_batch_proof AFTER INSERT ON {_BATCH} "
        f"DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.source_type = '{_SOURCE}') "
        "EXECUTE FUNCTION uvse_collective_installment_batch_guard()"
    )
    # Keep the previously installed 0123 function for payment/refund journals.
    # Every typed line gets the 0129 proof, even when added to an earlier batch.
    op.execute(f"DROP TRIGGER collective_custody_journal ON {_ENTRY}")
    op.execute(
        f"CREATE CONSTRAINT TRIGGER collective_custody_journal AFTER INSERT ON {_ENTRY} "
        "DEFERRABLE INITIALLY DEFERRED FOR EACH ROW "
        "WHEN (NOT uvse_is_collective_installment_batch(NEW.journal_batch_id)) "
        "EXECUTE FUNCTION uvse_collective_custody_journal_guard()"
    )
    op.execute(
        f"CREATE CONSTRAINT TRIGGER collective_installment_entry_proof AFTER INSERT ON {_ENTRY} "
        "DEFERRABLE INITIALLY DEFERRED FOR EACH ROW "
        "WHEN (uvse_is_collective_installment_batch(NEW.journal_batch_id)) "
        "EXECUTE FUNCTION uvse_collective_installment_entry_guard()"
    )
    op.execute(
        "CREATE TRIGGER collective_installment_refund_fence "
        f"BEFORE INSERT OR UPDATE OF payment_allocation_id ON {_REFUND} "
        "FOR EACH ROW EXECUTE FUNCTION uvse_collective_installment_refund_fence()"
    )


def downgrade() -> None:
    op.execute(f"LOCK TABLE {_TABLE} IN ACCESS EXCLUSIVE MODE")
    if op.get_bind().scalar(sa.text(f"SELECT EXISTS (SELECT 1 FROM {_TABLE})")):
        raise RuntimeError("Collective installment settlement history must be retained")
    op.execute(f"DROP TRIGGER collective_installment_refund_fence ON {_REFUND}")
    op.execute(f"DROP TRIGGER collective_installment_batch_proof ON {_BATCH}")
    op.execute(f"DROP TRIGGER collective_installment_entry_proof ON {_ENTRY}")
    op.execute(f"DROP TRIGGER collective_custody_journal ON {_ENTRY}")
    op.execute(
        f"CREATE CONSTRAINT TRIGGER collective_custody_journal AFTER INSERT ON {_ENTRY} "
        "DEFERRABLE INITIALLY DEFERRED FOR EACH ROW "
        "EXECUTE FUNCTION uvse_collective_custody_journal_guard()"
    )
    op.drop_table(_TABLE)
    op.execute("DROP FUNCTION uvse_collective_installment_refund_fence()")
    op.execute("DROP FUNCTION uvse_collective_installment_batch_guard()")
    op.execute("DROP FUNCTION uvse_collective_installment_entry_guard()")
    op.execute("DROP FUNCTION uvse_is_collective_installment_batch(uuid)")
    op.execute("DROP FUNCTION uvse_collective_installment_settlement_guard()")
    op.execute("DROP FUNCTION uvse_require_collective_installment_journal(uuid)")
