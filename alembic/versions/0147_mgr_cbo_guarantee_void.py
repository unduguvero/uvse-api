"""Restore the exact original CBO funds and void only an unpaid guarantee."""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0147_mgr_cbo_guarantee_void"
down_revision: str | None = "0146_mgr_cbo_guarantee_repayment"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_VOID = "uvse_finance_mgr_cbo_guarantee_void"
_USE = "uvse_finance_mgr_cbo_guarantee_use"
_REFUND = "uvse_finance_contribution_refund"
_ALLOCATION = "uvse_finance_contribution_payment_allocation"
_BATCH = "uvse_finance_journal_batch"
_ENTRY = "uvse_finance_journal_entry"
_PAYOUT = "uvse_finance_contribution_payout"
_REFUND_SOURCE = "finance.contribution.mgr.cbo_guarantee_refund"

# Extend the exact bodies installed by the prior migrations while preserving their
# wallet and savings behavior, including on databases already stamped at 0146.
_WALLET_OR_SAVINGS_HOLD = """AND uvse_mgr_savings_payment_proven(savings.allocation_id)
            )"""
_SAVINGS_REVERSAL_DIGEST = """WHERE cycle.id = cycle_ref AND EXISTS (
                SELECT 1 FROM uvse_finance_contribution_payment_allocation payment
                WHERE payment.cycle_id = cycle.id AND payment.source_savings_account_id IS NOT NULL
            )"""
_WALLET_REVERSAL_PROOF_END = """                      )
                  ) ELSE (
                      restored.posted_at = reversal.posted_at"""
_SPLIT_REQUIRED = (
    "AND EXISTS (SELECT 1 FROM uvse_finance_mgr_allocation_reversal r WHERE r.case_id = c.id)"
)


def _activate_cbo_reversal_dispatch(*, enabled: bool) -> None:
    changes = (
        (
            "uvse_mgr_recovery_payout_hold()",
            _WALLET_OR_SAVINGS_HOLD,
            _WALLET_OR_SAVINGS_HOLD
            + "\n            OR uvse_mgr_cbo_payout_recovery_proven(attempt.obligation_id)",
        ),
        (
            "uvse_mgr_reversal_savings_digest(uuid)",
            _SAVINGS_REVERSAL_DIGEST,
            """WHERE cycle.id = cycle_ref AND (
                uvse_mgr_cycle_has_cbo_guarantee(cycle.id) OR EXISTS (
                    SELECT 1 FROM uvse_finance_contribution_payment_allocation payment
                    WHERE payment.cycle_id = cycle.id AND payment.source_savings_account_id IS NOT NULL
                )
            )""",
        ),
        (
            "uvse_mgr_exact_reversal_refund(uuid,uuid)",
            _WALLET_REVERSAL_PROOF_END,
            _WALLET_REVERSAL_PROOF_END.replace(
                ")\n", ") OR uvse_mgr_cbo_guarantee_void_proven(refund.id)\n", 1
            ),
        ),
        (
            "uvse_mgr_reversal_settlement_guard()",
            _SPLIT_REQUIRED,
            "AND (EXISTS (SELECT 1 FROM uvse_finance_mgr_allocation_reversal r WHERE r.case_id = c.id)"
            " OR uvse_mgr_cycle_has_cbo_guarantee(cy.id))",
        ),
    )
    for signature, legacy, guarantee in changes:
        before, after = (legacy, guarantee) if enabled else (guarantee, legacy)
        op.execute(f"""
            DO $migration$
            DECLARE installed text; replacement text;
            BEGIN
                SELECT pg_get_functiondef('{signature}'::regprocedure) INTO STRICT installed;
                replacement := replace(installed, $before${before}$before$, $after${after}$after$);
                IF length(installed) - length(replace(installed, $before${before}$before$, ''))
                    <> length($before${before}$before$)
                THEN
                    RAISE EXCEPTION 'Unexpected prior MGR function definition for {signature}';
                END IF;
                EXECUTE replacement;
            END
            $migration$;
        """)


def upgrade() -> None:
    op.create_table(
        _VOID,
        sa.Column(
            "commitment_id",
            sa.Uuid(),
            sa.ForeignKey(f"{_USE}.commitment_id", ondelete="RESTRICT"),
            primary_key=True,
        ),
        sa.Column(
            "refund_id",
            sa.Uuid(),
            sa.ForeignKey(f"{_REFUND}.id", ondelete="RESTRICT"),
            nullable=False,
            unique=True,
        ),
        sa.Column(
            "reversal_case_id",
            sa.Uuid(),
            sa.ForeignKey("uvse_finance_mgr_reversal_case.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column(
            "audit_id",
            sa.Uuid(),
            sa.ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("voided_at", sa.DateTime(timezone=True), nullable=False),
    )
    _install_void_proof()
    _install_refund_guards()
    _install_payout_guard()
    _activate_cbo_reversal_dispatch(enabled=True)


def _install_void_proof() -> None:
    op.execute(f"""
        CREATE FUNCTION uvse_mgr_cycle_has_cbo_guarantee(cycle_ref uuid)
        RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT EXISTS (
                SELECT 1 FROM uvse_finance_contribution_payment_command command
                WHERE command.cycle_id = cycle_ref AND command.state = 'posted'
                  AND command.funding_basis = 'overdue_cbo_guarantee'
            )
        $$;

        CREATE OR REPLACE FUNCTION uvse_mgr_cbo_guarantee_voided(commitment_ref uuid)
        RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT EXISTS (SELECT 1 FROM {_VOID} WHERE commitment_id = commitment_ref)
        $$;

        CREATE FUNCTION uvse_mgr_cbo_guarantee_void_proven(refund_ref uuid)
        RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT EXISTS (
                SELECT 1 FROM {_VOID} cancelled
                JOIN {_USE} original ON original.commitment_id = cancelled.commitment_id
                JOIN {_ALLOCATION} payment ON payment.id = original.allocation_id
                JOIN {_REFUND} refund ON refund.id = cancelled.refund_id
                JOIN uvse_finance_mgr_cbo_guarantee_commitment terms ON terms.id = original.commitment_id
                JOIN uvse_finance_contribution_escrow escrow ON escrow.id = original.escrow_id
                JOIN uvse_finance_mgr_reversal_case reversal ON reversal.id = cancelled.reversal_case_id
                JOIN uvse_finance_mgr_reversal_approval branch_approval
                  ON branch_approval.case_id = reversal.id AND branch_approval.side = 'branch'
                JOIN uvse_finance_mgr_reversal_approval group_approval
                  ON group_approval.case_id = reversal.id AND group_approval.side = 'group'
                JOIN uvse_finance_wallet treasury ON treasury.id = original.source_wallet_id
                JOIN uvse_finance_account treasury_ledger ON treasury_ledger.id = original.source_ledger_id
                JOIN uvse_finance_contribution_cycle cycle ON cycle.id = payment.cycle_id
                JOIN uvse_audit_record audit ON audit.id = cancelled.audit_id
                WHERE refund.id = refund_ref AND original.state = 'posted'
                  AND original.posted_at <= cancelled.voided_at
                  AND reversal.state = 'posted' AND reversal.cycle_id = payment.cycle_id
                  AND reversal.group_id = terms.group_id AND reversal.branch_id = escrow.branch_organization_id
                  AND escrow.ledger_account_id = original.escrow_ledger_id
                  AND cycle.state = 'cancelled' AND cycle.ended_at = cancelled.voided_at
                  AND reversal.posted_at = cancelled.voided_at AND reversal.posted_audit_id = audit.id
                  AND audit.actor_type = 'user'
                  AND audit.actor_id IN (branch_approval.identity_id, group_approval.identity_id)
                  AND audit.action = 'finance.contribution.mgr_reversal_posted' AND audit.outcome = 'success'
                  AND audit.resource_type = 'merry_go_round_reversal' AND audit.resource_id = reversal.id
                  AND audit.scope_id = terms.group_id
                  AND refund.payment_allocation_id = payment.id AND refund.state = 'posted'
                  AND refund.posted_at = cancelled.voided_at AND refund.destination_wallet_id = treasury.id
                  AND refund.destination_savings_account_id IS NULL
                  AND refund.branch_approved_by = branch_approval.identity_id
                  AND refund.owner_approved_by = group_approval.identity_id
                  AND treasury.identity_id IS NULL AND treasury.organization_id = terms.cbo_id
                  AND treasury.purpose = 'general' AND treasury.currency = 'KES'
                  AND treasury.ledger_account_id = treasury_ledger.id
                  AND treasury_ledger.account_type = 'liability' AND treasury_ledger.normal_side = 'credit'
                  AND treasury_ledger.currency = 'KES'
                  AND refund.amount_minor = original.principal_minor AND payment.amount_minor = refund.amount_minor
                  AND payment.refunded_minor = refund.amount_minor
                  AND uvse_mgr_cbo_guarantee_payment_proven(payment.id)
                  AND uvse_mgr_cbo_guarantee_has_repayment(original.commitment_id) IS FALSE
                  AND uvse_mgr_reversal_journal_pair(
                      refund.journal_batch_id, audit.id, '{_REFUND_SOURCE}', refund.id,
                      original.escrow_ledger_id, treasury_ledger.id, refund.amount_minor
                  )
                  AND EXISTS (
                      SELECT 1 FROM {_BATCH} journal
                      WHERE journal.id = refund.journal_batch_id AND journal.posted_at = cancelled.voided_at
                  )
                  AND NOT EXISTS (
                      SELECT 1 FROM {_PAYOUT} payout WHERE payout.cycle_id = cycle.id
                        AND (payout.state <> 'rejected' OR payout.journal_batch_id IS NOT NULL
                             OR payout.posted_at IS NOT NULL OR payout.destination_wallet_id IS NOT NULL
                             OR EXISTS (
                                 SELECT 1 FROM {_BATCH} issued WHERE issued.source_type = 'finance.contribution.payout'
                                   AND issued.source_id = payout.id AND issued.state = 'posted'
                             ))
                  )
            )
        $$;

        CREATE FUNCTION uvse_guard_mgr_cbo_guarantee_void_retention()
        RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP <> 'INSERT' THEN
                RAISE EXCEPTION 'MGR guarantee cancellation evidence is immutable' USING ERRCODE = '23514';
            END IF;
            IF current_setting('transaction_isolation') NOT IN ('read committed', 'read uncommitted') THEN
                RAISE EXCEPTION 'MGR guarantee cancellation requires read committed isolation'
                    USING ERRCODE = '23514', CONSTRAINT = 'mgr_cbo_guarantee_void_proof';
            END IF;
            PERFORM 1 FROM {_USE} WHERE commitment_id = NEW.commitment_id AND state = 'posted' FOR UPDATE NOWAIT;
            IF NOT FOUND OR uvse_mgr_cbo_guarantee_has_repayment(NEW.commitment_id) IS DISTINCT FROM false THEN
                RAISE EXCEPTION 'A repaid or unproved MGR guarantee cannot be voided' USING ERRCODE = '23514',
                    CONSTRAINT = 'mgr_cbo_guarantee_void_proof';
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE TRIGGER mgr_cbo_guarantee_void_retention BEFORE INSERT OR UPDATE OR DELETE ON {_VOID}
            FOR EACH ROW EXECUTE FUNCTION uvse_guard_mgr_cbo_guarantee_void_retention();
        CREATE TRIGGER mgr_cbo_guarantee_void_not_truncated BEFORE TRUNCATE ON {_VOID}
            FOR EACH STATEMENT EXECUTE FUNCTION uvse_guard_mgr_cbo_guarantee_void_retention();
    """)


def _install_refund_guards() -> None:
    op.execute(f"""
        CREATE FUNCTION uvse_guard_mgr_cbo_guarantee_refund()
        RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE refund_ref uuid; batch_ref uuid;
        BEGIN
            IF TG_TABLE_NAME = '{_VOID}' THEN
                refund_ref := NEW.refund_id;
            ELSIF TG_TABLE_NAME = '{_REFUND}' THEN
                SELECT refund.id INTO refund_ref FROM {_REFUND} refund
                JOIN {_USE} original ON original.allocation_id = refund.payment_allocation_id
                WHERE refund.id = NEW.id AND refund.state = 'posted';
            ELSIF TG_TABLE_NAME = '{_ALLOCATION}' THEN
                IF NEW.refunded_minor <> 0 AND EXISTS (
                    SELECT 1 FROM {_USE} original WHERE original.allocation_id = NEW.id
                ) THEN
                    SELECT refund.id INTO refund_ref FROM {_REFUND} refund
                    WHERE refund.payment_allocation_id = NEW.id AND refund.state = 'posted';
                    IF NOT FOUND THEN
                        RAISE EXCEPTION 'An MGR guarantee allocation cannot be marked returned without its refund'
                            USING ERRCODE = '23514', CONSTRAINT = TG_NAME;
                    END IF;
                END IF;
            ELSE
                IF TG_TABLE_NAME = '{_BATCH}' THEN
                    batch_ref := NEW.id;
                ELSE
                    batch_ref := NEW.journal_batch_id;
                END IF;
                SELECT journal.source_id INTO refund_ref FROM {_BATCH} journal
                WHERE journal.id = batch_ref AND journal.source_type = '{_REFUND_SOURCE}' AND journal.state = 'posted';
                IF FOUND AND NOT EXISTS (
                    SELECT 1 FROM {_REFUND} refund WHERE refund.id = refund_ref AND refund.journal_batch_id = batch_ref
                ) THEN
                    RAISE EXCEPTION 'An MGR guarantee restoration journal requires its exact refund'
                        USING ERRCODE = '23514', CONSTRAINT = TG_NAME;
                END IF;
            END IF;
            IF refund_ref IS NOT NULL AND NOT uvse_mgr_cbo_guarantee_void_proven(refund_ref) THEN
                RAISE EXCEPTION 'MGR guarantee restoration requires a proven unpaid cancellation'
                    USING ERRCODE = '23514', CONSTRAINT = TG_NAME;
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE CONSTRAINT TRIGGER mgr_cbo_guarantee_void_proof AFTER INSERT ON {_VOID}
            DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION uvse_guard_mgr_cbo_guarantee_refund();
        CREATE CONSTRAINT TRIGGER mgr_cbo_guarantee_refund_proof AFTER INSERT OR UPDATE ON {_REFUND}
            DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.state = 'posted')
            EXECUTE FUNCTION uvse_guard_mgr_cbo_guarantee_refund();
        CREATE CONSTRAINT TRIGGER mgr_cbo_guarantee_refunded_allocation_proof AFTER INSERT OR UPDATE ON {_ALLOCATION}
            DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.refunded_minor <> 0)
            EXECUTE FUNCTION uvse_guard_mgr_cbo_guarantee_refund();
        CREATE CONSTRAINT TRIGGER mgr_cbo_guarantee_refund_batch_proof AFTER INSERT OR UPDATE ON {_BATCH}
            DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.source_type = '{_REFUND_SOURCE}')
            EXECUTE FUNCTION uvse_guard_mgr_cbo_guarantee_refund();
        CREATE CONSTRAINT TRIGGER mgr_cbo_guarantee_refund_entry_proof AFTER INSERT ON {_ENTRY}
            DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION uvse_guard_mgr_cbo_guarantee_refund();

        CREATE FUNCTION uvse_guard_mgr_cbo_guarantee_retained_refund()
        RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP = 'TRUNCATE' THEN
                IF EXISTS (SELECT 1 FROM {_VOID}) THEN
                    RAISE EXCEPTION 'MGR guarantee restoration evidence is immutable' USING ERRCODE = '23514';
                END IF;
                RETURN NULL;
            END IF;
            IF (TG_TABLE_NAME = '{_REFUND}' AND EXISTS (SELECT 1 FROM {_VOID} WHERE refund_id = OLD.id))
                OR (TG_TABLE_NAME = '{_ALLOCATION}' AND EXISTS (
                    SELECT 1 FROM {_USE} original
                    JOIN {_VOID} cancelled ON cancelled.commitment_id = original.commitment_id
                    WHERE original.allocation_id = OLD.id
                ))
            THEN
                RAISE EXCEPTION 'MGR guarantee restoration evidence is immutable' USING ERRCODE = '23514';
            END IF;
            IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
            RETURN NEW;
        END;
        $$;
        CREATE TRIGGER mgr_cbo_guarantee_retained_refund BEFORE UPDATE OR DELETE ON {_REFUND}
            FOR EACH ROW EXECUTE FUNCTION uvse_guard_mgr_cbo_guarantee_retained_refund();
        CREATE TRIGGER mgr_cbo_guarantee_retained_allocation BEFORE UPDATE OR DELETE ON {_ALLOCATION}
            FOR EACH ROW EXECUTE FUNCTION uvse_guard_mgr_cbo_guarantee_retained_refund();
        CREATE TRIGGER mgr_cbo_guarantee_retained_refund_not_truncated BEFORE TRUNCATE ON {_REFUND}
            FOR EACH STATEMENT EXECUTE FUNCTION uvse_guard_mgr_cbo_guarantee_retained_refund();
        CREATE TRIGGER mgr_cbo_guarantee_retained_allocation_not_truncated BEFORE TRUNCATE ON {_ALLOCATION}
            FOR EACH STATEMENT EXECUTE FUNCTION uvse_guard_mgr_cbo_guarantee_retained_refund();
    """)


def _install_payout_guard() -> None:
    op.execute(f"""
        CREATE FUNCTION uvse_mgr_cbo_payout_recovery_proven(obligation_ref uuid)
        RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT EXISTS (
                SELECT 1 FROM {_USE} original WHERE original.obligation_id = obligation_ref
                  AND uvse_mgr_cbo_guarantee_payment_proven(original.allocation_id)
            )
        $$;

        CREATE FUNCTION uvse_guard_mgr_cbo_guarantee_payout() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF EXISTS (
                SELECT 1 FROM uvse_finance_merry_go_round_round turn
                JOIN uvse_finance_merry_go_round_recipient recipient ON recipient.id = turn.recipient_id
                JOIN uvse_finance_mgr_recovery_attempt attempt
                  ON attempt.cycle_id = turn.cycle_id AND attempt.member_id = recipient.identity_id
                WHERE turn.cycle_id = NEW.cycle_id AND uvse_mgr_cbo_payout_recovery_proven(attempt.obligation_id)
            ) THEN
                RAISE EXCEPTION 'MGR recipient funded by a CBO guarantee cannot be paid out'
                    USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE TRIGGER mgr_cbo_guarantee_payout_guard BEFORE INSERT OR UPDATE ON {_PAYOUT}
            FOR EACH ROW WHEN (NEW.state = 'posted' OR NEW.journal_batch_id IS NOT NULL)
            EXECUTE FUNCTION uvse_guard_mgr_cbo_guarantee_payout();
    """)


def downgrade() -> None:
    op.execute(f"""
        LOCK TABLE {_VOID} IN ACCESS EXCLUSIVE MODE;
        DO $$ BEGIN
            IF EXISTS (SELECT 1 FROM {_VOID}) THEN
                RAISE EXCEPTION 'Cannot downgrade retained MGR guarantee cancellations';
            END IF;
        END $$;
    """)
    _activate_cbo_reversal_dispatch(enabled=False)
    op.execute(f"""
        DROP TRIGGER mgr_cbo_guarantee_payout_guard ON {_PAYOUT};
        DROP FUNCTION uvse_guard_mgr_cbo_guarantee_payout();
        DROP TRIGGER mgr_cbo_guarantee_refund_entry_proof ON {_ENTRY};
        DROP TRIGGER mgr_cbo_guarantee_refund_batch_proof ON {_BATCH};
        DROP TRIGGER mgr_cbo_guarantee_refund_proof ON {_REFUND};
        DROP TRIGGER mgr_cbo_guarantee_refunded_allocation_proof ON {_ALLOCATION};
        DROP TRIGGER mgr_cbo_guarantee_void_proof ON {_VOID};
        DROP TRIGGER mgr_cbo_guarantee_retained_refund_not_truncated ON {_REFUND};
        DROP TRIGGER mgr_cbo_guarantee_retained_allocation_not_truncated ON {_ALLOCATION};
        DROP TRIGGER mgr_cbo_guarantee_retained_refund ON {_REFUND};
        DROP TRIGGER mgr_cbo_guarantee_retained_allocation ON {_ALLOCATION};
        DROP FUNCTION uvse_guard_mgr_cbo_guarantee_retained_refund();
        DROP FUNCTION uvse_guard_mgr_cbo_guarantee_refund();
        DROP TRIGGER mgr_cbo_guarantee_void_not_truncated ON {_VOID};
        DROP TRIGGER mgr_cbo_guarantee_void_retention ON {_VOID};
        DROP FUNCTION uvse_guard_mgr_cbo_guarantee_void_retention();
        CREATE OR REPLACE FUNCTION uvse_mgr_cbo_guarantee_voided(commitment_ref uuid)
            RETURNS boolean LANGUAGE sql STABLE AS $$ SELECT false $$;
        DROP FUNCTION uvse_mgr_cbo_guarantee_void_proven(uuid);
        DROP FUNCTION uvse_mgr_cbo_payout_recovery_proven(uuid);
        DROP FUNCTION uvse_mgr_cycle_has_cbo_guarantee(uuid);
    """)
    op.drop_table(_VOID)
