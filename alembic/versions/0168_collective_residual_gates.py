"""Keep member moves and exit review open while an original payer's residual is held."""

import sqlalchemy as sa

from alembic import op

revision: str = "0168_collective_residual_gates"
down_revision: str | None = "0167_provider_payout_costs"
branch_labels: str | tuple[str, ...] | None = None
depends_on: str | tuple[str, ...] | None = None

_ALLOCATION = "uvse_finance_contribution_payment_allocation"
_CYCLE = "uvse_finance_contribution_cycle"
_INDEX = "ix_contrib_alloc_payer_cycle"


def upgrade() -> None:
    op.create_index(
        _INDEX,
        _ALLOCATION,
        ["payer_identity_id", "cycle_id"],
        postgresql_where=sa.text("source_wallet_id IS NOT NULL"),
    )
    _residual_obligation()
    _apply_fences()


def _residual_obligation() -> None:
    op.execute(f"""
        CREATE FUNCTION uvse_member_has_collective_residual(member_ref uuid, scope_ref uuid DEFAULT NULL)
        RETURNS boolean LANGUAGE sql STABLE AS $$
            WITH candidate AS (
                SELECT DISTINCT cycle.id, cycle.escrow_account_id, cycle.collected_minor
                FROM {_ALLOCATION} payment
                JOIN {_CYCLE} cycle ON cycle.id = payment.cycle_id
                JOIN uvse_finance_contribution_program goal ON goal.id = cycle.program_id
                JOIN uvse_finance_contribution_escrow escrow ON escrow.id = cycle.escrow_account_id
                WHERE payment.payer_identity_id = member_ref AND payment.source_wallet_id IS NOT NULL
                  AND program_type = 'organization_goal' AND goal.state = 'cancelled'
                  AND cycle.state IN ('refund_pending','cancelled')
                  AND escrow.goal_program_id = goal.id
                  AND (scope_ref IS NULL OR goal.scope_organization_id = scope_ref)
                  AND EXISTS (
                      SELECT 1 FROM uvse_finance_contribution_closeout_request closeout
                      WHERE closeout.cycle_id = cycle.id AND closeout.state = 'approved'
                        AND closeout.request_type = 'end' AND closeout.decision_audit_id IS NOT NULL
                  )
                  AND NOT EXISTS (
                      SELECT 1 FROM uvse_finance_collective_residual_case terms
                      JOIN uvse_finance_collective_residual_settlement receipt ON receipt.closeout_id = terms.closeout_id
                      WHERE terms.cycle_id = cycle.id
                  )
            ), outstanding AS (
                SELECT candidate.id, candidate.escrow_account_id, candidate.collected_minor - sum(installment.amount_minor)
                    AS residual_minor
                FROM candidate
                JOIN uvse_finance_collective_installment_settlement installment
                  ON installment.cycle_id = candidate.id AND installment.escrow_account_id = candidate.escrow_account_id
                GROUP BY candidate.id, candidate.escrow_account_id, candidate.collected_minor
                HAVING candidate.collected_minor > sum(installment.amount_minor)
            ), weights AS (
                SELECT outstanding.id AS cycle_id, outstanding.residual_minor,
                       wallet.id AS wallet_id, wallet.identity_id, sum(payment.amount_minor) AS paid_minor
                FROM outstanding
                JOIN {_ALLOCATION} payment ON payment.cycle_id = outstanding.id
                    AND payment.escrow_account_id = outstanding.escrow_account_id AND payment.refunded_minor = 0
                JOIN uvse_finance_wallet wallet ON wallet.id = payment.source_wallet_id
                    AND wallet.identity_id = payment.payer_identity_id AND wallet.purpose = 'personal'
                    AND wallet.organization_id IS NULL
                JOIN uvse_finance_contribution_payment_command payment_command
                    ON payment_command.id = payment.payment_command_id
                    AND payment_command.cycle_id = payment.cycle_id
                    AND payment_command.source_wallet_id = payment.source_wallet_id
                    AND payment_command.payer_identity_id = payment.payer_identity_id
                    AND payment_command.journal_batch_id = payment.journal_batch_id
                    AND payment_command.participation_id = payment.participation_id
                    AND payment_command.amount_minor = payment.amount_minor
                    AND payment_command.state = 'posted' AND payment_command.funding_basis = 'owner_wallet'
                -- A frozen destination remains owed its share until a valid settlement posts.
                GROUP BY outstanding.id, outstanding.residual_minor, wallet.id, wallet.identity_id
            ), portions AS (
                SELECT *, div(paid_minor * residual_minor, sum(paid_minor) OVER (PARTITION BY cycle_id)) AS whole_minor,
                    mod(paid_minor * residual_minor, sum(paid_minor) OVER (PARTITION BY cycle_id)) AS remainder
                FROM weights
            ), ranked AS (
                SELECT *, row_number() OVER (PARTITION BY cycle_id ORDER BY remainder DESC, wallet_id) AS priority,
                    sum(whole_minor) OVER (PARTITION BY cycle_id) AS distributed_minor
                FROM portions
            )
            SELECT EXISTS (
                SELECT 1 FROM ranked
                WHERE identity_id = member_ref
                  AND (whole_minor > 0 OR priority <= residual_minor - distributed_minor)
            )
        $$;
    """)


def _apply_fences() -> None:
    op.execute(f"""
        CREATE FUNCTION uvse_collective_residual_activation_lock() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF EXISTS (
                SELECT 1 FROM uvse_finance_contribution_program goal
                JOIN uvse_finance_collective_installment_settlement installment ON installment.cycle_id = NEW.id
                WHERE goal.id = NEW.program_id AND goal.program_type = 'organization_goal'
            ) THEN
                -- Claims and membership decisions serialize on the original identities.
                -- Yield to a competing writer because this update already holds the cycle.
                PERFORM identity.id FROM uvse_identity identity
                WHERE identity.id IN (
                    SELECT payment.payer_identity_id FROM {_ALLOCATION} payment
                    WHERE payment.cycle_id = NEW.id AND payment.source_wallet_id IS NOT NULL
                ) ORDER BY identity.id FOR UPDATE NOWAIT;
            END IF;
            RETURN NEW;
        END;
        $$;

        CREATE FUNCTION uvse_guard_collective_residual_member_move() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE payer_ref uuid; scope_ref uuid;
        BEGIN
            IF TG_TABLE_NAME = 'uvse_membership_transfer' THEN
                payer_ref := NEW.member_id;
            ELSE
                payer_ref := OLD.user_id;
                scope_ref := OLD.group_id;
            END IF;
            IF current_setting('transaction_isolation') NOT IN ('read committed','read uncommitted') THEN
                RAISE EXCEPTION 'Membership transfer requires current collective refund visibility'
                    USING ERRCODE = '23514', CONSTRAINT = 'collective_residual_member_move';
            END IF;
            PERFORM id FROM uvse_identity WHERE id = payer_ref FOR UPDATE NOWAIT;
            IF uvse_member_has_collective_residual(payer_ref, scope_ref) THEN
                RAISE EXCEPTION 'Membership transfer has a pending collective refund'
                    USING ERRCODE = '23514', CONSTRAINT = 'collective_residual_member_move';
            END IF;
            RETURN NEW;
        END;
        $$;

        CREATE FUNCTION uvse_guard_collective_residual_exit_review() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE payer_ref uuid;
        BEGIN
            SELECT member_id INTO payer_ref FROM uvse_finance_member_exit_case WHERE id = NEW.case_id;
            PERFORM id FROM uvse_identity WHERE id = payer_ref FOR UPDATE NOWAIT;
            IF NOT coalesce('collective_commitments' = ANY(NEW.blockers), false)
               AND uvse_member_has_collective_residual(payer_ref) THEN
                RAISE EXCEPTION 'Exit review must retain the pending collective refund'
                    USING ERRCODE = '23514', CONSTRAINT = 'collective_residual_exit_review';
            END IF;
            RETURN NEW;
        END;
        $$;

        CREATE TRIGGER collective_residual_member_activation BEFORE UPDATE OF state ON {_CYCLE}
        FOR EACH ROW WHEN (NEW.state = 'refund_pending' AND OLD.state IS DISTINCT FROM NEW.state)
        EXECUTE FUNCTION uvse_collective_residual_activation_lock();

        CREATE TRIGGER collective_residual_member_move BEFORE UPDATE OF state ON uvse_membership_transfer
        FOR EACH ROW WHEN (NEW.state = 'approved' AND OLD.state IS DISTINCT FROM NEW.state)
        EXECUTE FUNCTION uvse_guard_collective_residual_member_move();

        CREATE TRIGGER collective_residual_group_move BEFORE UPDATE OF group_id ON uvse_membership
        FOR EACH ROW WHEN (OLD.group_id IS NOT NULL AND OLD.cbo_id = NEW.cbo_id AND
                           OLD.group_id IS DISTINCT FROM NEW.group_id)
        EXECUTE FUNCTION uvse_guard_collective_residual_member_move();

        CREATE TRIGGER collective_residual_exit_review BEFORE INSERT ON uvse_finance_member_exit_review
        FOR EACH ROW WHEN (NEW.outcome <> 'withdrawn')
        EXECUTE FUNCTION uvse_guard_collective_residual_exit_review();
    """)


def downgrade() -> None:
    op.execute(f"LOCK TABLE {_CYCLE} IN SHARE ROW EXCLUSIVE MODE")
    if op.get_bind().scalar(
        sa.text(f"""
        SELECT EXISTS (
            SELECT 1 FROM {_CYCLE} cycle
            JOIN uvse_finance_contribution_program goal ON goal.id = cycle.program_id
            JOIN {_ALLOCATION} payment ON payment.cycle_id = cycle.id
            WHERE goal.program_type = 'organization_goal' AND cycle.state IN ('refund_pending','cancelled')
              AND uvse_member_has_collective_residual(payment.payer_identity_id)
        )
    """)
    ):
        raise RuntimeError(
            "Resolve held collective residual refunds before removing the member obligation guards"
        )
    op.execute("DROP TRIGGER collective_residual_exit_review ON uvse_finance_member_exit_review")
    op.execute("DROP TRIGGER collective_residual_group_move ON uvse_membership")
    op.execute("DROP TRIGGER collective_residual_member_move ON uvse_membership_transfer")
    op.execute(f"DROP TRIGGER collective_residual_member_activation ON {_CYCLE}")
    op.execute("DROP FUNCTION uvse_guard_collective_residual_exit_review()")
    op.execute("DROP FUNCTION uvse_guard_collective_residual_member_move()")
    op.execute("DROP FUNCTION uvse_collective_residual_activation_lock()")
    op.execute("DROP FUNCTION uvse_member_has_collective_residual(uuid, uuid)")
    op.drop_index(_INDEX, table_name=_ALLOCATION)
