"""Apply a separate ordinary savings mandate after the original wallet attempt."""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0142_mgr_savings_application"
down_revision: str | None = "0141_mgr_savings_mandate"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_APPLICATION = "uvse_finance_mgr_savings_recovery_application"
_COMMAND = "uvse_finance_contribution_payment_command"
_ALLOCATION = "uvse_finance_contribution_payment_allocation"
_REFUND = "uvse_finance_contribution_refund"
_SAVINGS = "uvse_finance_savings_account"
_MANDATE = "uvse_finance_mgr_savings_recovery_mandate"
_NOTICE = "uvse_finance_mgr_savings_recovery_notice"
_ATTEMPT = "uvse_finance_mgr_recovery_attempt"
_BATCH = "uvse_finance_journal_batch"
_ENTRY = "uvse_finance_journal_entry"
_PAY_SOURCE = "finance.contribution.mgr.savings_recovery_payment"
_REFUND_SOURCE = "finance.contribution.mgr.savings_recovery_refund"

_SOURCE_FIELDS = (
    (_COMMAND, "source_wallet_id", "source_savings_account_id"),
    (_ALLOCATION, "source_wallet_id", "source_savings_account_id"),
    (_REFUND, "destination_wallet_id", "destination_savings_account_id"),
)


def upgrade() -> None:
    for table, wallet, savings in _SOURCE_FIELDS:
        op.add_column(table, sa.Column(savings, sa.Uuid()))
        op.create_foreign_key(None, table, _SAVINGS, [savings], ["id"], ondelete="RESTRICT")
        op.alter_column(table, wallet, nullable=True, existing_type=sa.Uuid())
    op.drop_constraint("funding_basis", _COMMAND, type_="check")
    op.create_check_constraint(
        "funding_basis",
        _COMMAND,
        "(funding_basis IN ('owner_wallet','overdue_wallet_recovery') AND "
        "source_wallet_id IS NOT NULL AND source_savings_account_id IS NULL) OR "
        "(funding_basis = 'overdue_savings_recovery' AND "
        "source_wallet_id IS NULL AND source_savings_account_id IS NOT NULL)",
    )
    op.create_check_constraint(
        "source", _ALLOCATION, "(source_wallet_id IS NULL) <> (source_savings_account_id IS NULL)"
    )
    op.create_check_constraint(
        "destination",
        _REFUND,
        "(destination_wallet_id IS NULL) <> (destination_savings_account_id IS NULL)",
    )
    op.create_table(
        _APPLICATION,
        sa.Column(
            "obligation_id",
            sa.Uuid(),
            sa.ForeignKey(f"{_ATTEMPT}.obligation_id", ondelete="RESTRICT"),
            primary_key=True,
        ),
        sa.Column(
            "mandate_id",
            sa.Uuid(),
            sa.ForeignKey(f"{_MANDATE}.id", ondelete="RESTRICT"),
            nullable=False,
            unique=True,
        ),
        sa.Column(
            "savings_account_id",
            sa.Uuid(),
            sa.ForeignKey(f"{_SAVINGS}.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column(
            "payment_command_id",
            sa.Uuid(),
            sa.ForeignKey(f"{_COMMAND}.id", ondelete="RESTRICT"),
            nullable=False,
            unique=True,
        ),
        sa.Column(
            "allocation_id",
            sa.Uuid(),
            sa.ForeignKey(f"{_ALLOCATION}.id", ondelete="RESTRICT"),
            nullable=False,
            unique=True,
        ),
        sa.Column(
            "audit_id",
            sa.Uuid(),
            sa.ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"),
            nullable=False,
            unique=True,
        ),
        sa.Column("outstanding_before_minor", sa.BigInteger(), nullable=False),
        sa.Column("applied_minor", sa.BigInteger(), nullable=False),
        sa.Column("posted_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("applied_minor > 0", name="amount"),
        sa.CheckConstraint("outstanding_before_minor >= applied_minor", name="outstanding"),
    )
    _install_payment_proof()
    _install_custody_dispatch()
    op.execute("""
        CREATE FUNCTION uvse_mgr_cbo_payout_recovery_proven(obligation_ref uuid)
        RETURNS boolean LANGUAGE sql STABLE AS $$ SELECT false $$;
    """)
    _install_payout_hold(allow_savings=True)


def _install_payment_proof() -> None:
    op.execute(f"""
        CREATE FUNCTION uvse_mgr_savings_exact_journal(
            batch_ref uuid, debit_ref uuid, credit_ref uuid, amount_ref bigint
        ) RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT debit_ref <> credit_ref AND amount_ref > 0
                AND (SELECT count(*) FROM {_ENTRY} WHERE journal_batch_id = batch_ref) = 2
                AND EXISTS (SELECT 1 FROM {_ENTRY} WHERE journal_batch_id = batch_ref AND account_id = debit_ref
                            AND direction = 'debit' AND amount_minor = amount_ref AND currency = 'KES')
                AND EXISTS (SELECT 1 FROM {_ENTRY} WHERE journal_batch_id = batch_ref AND account_id = credit_ref
                            AND direction = 'credit' AND amount_minor = amount_ref AND currency = 'KES');
        $$;

        CREATE FUNCTION uvse_mgr_savings_payment_proven(payment_ref uuid)
        RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT EXISTS (
                SELECT 1 FROM {_APPLICATION} app
                JOIN {_ATTEMPT} attempt ON attempt.obligation_id = app.obligation_id
                JOIN uvse_finance_mgr_recovery_notice wallet_notice ON wallet_notice.obligation_id = attempt.obligation_id
                JOIN {_MANDATE} mandate ON mandate.id = app.mandate_id
                JOIN {_NOTICE} notice ON notice.id = mandate.notice_id
                JOIN {_COMMAND} command ON command.id = app.payment_command_id
                JOIN {_ALLOCATION} allocation ON allocation.id = app.allocation_id
                JOIN uvse_finance_contribution_cycle_participation assignment ON assignment.id = app.obligation_id
                JOIN uvse_finance_contribution_cycle cycle ON cycle.id = allocation.cycle_id
                JOIN uvse_finance_contribution_escrow escrow ON escrow.id = allocation.escrow_account_id
                JOIN uvse_finance_account escrow_ledger ON escrow_ledger.id = escrow.ledger_account_id
                JOIN {_SAVINGS} savings ON savings.id = app.savings_account_id
                JOIN {_BATCH} batch ON batch.id = allocation.journal_batch_id
                JOIN uvse_audit_record payment_audit ON payment_audit.id = command.audit_record_id
                JOIN uvse_audit_record application_audit ON application_audit.id = app.audit_id
                WHERE allocation.id = payment_ref AND allocation.payment_command_id = command.id
                  AND notice.obligation_id = app.obligation_id AND notice.member_id = attempt.member_id
                  AND notice.savings_account_id = app.savings_account_id AND notice.savings_ledger_id = savings.ledger_account_id
                  AND savings.owner_identity_id = notice.member_id AND savings.purpose = 'personal_savings'
                  AND mandate.terms_digest = notice.terms_digest AND mandate.eligible_at >= notice.observed_at + interval '24 hours'
                  AND app.posted_at >= greatest(mandate.authorized_at, mandate.eligible_at) AND app.posted_at < notice.expires_at
                  AND app.applied_minor <= least(attempt.remaining_minor, notice.maximum_minor, assignment.assigned_minor)
                  AND allocation.payer_identity_id = notice.member_id AND command.payer_identity_id = notice.member_id
                  AND allocation.cycle_id = attempt.cycle_id AND command.cycle_id = attempt.cycle_id
                  AND allocation.program_id = attempt.program_id AND assignment.cycle_id = attempt.cycle_id
                  AND cycle.program_id = attempt.program_id AND cycle.escrow_account_id = escrow.id
                  AND wallet_notice.escrow_id = escrow.id AND wallet_notice.branch_id = escrow.branch_organization_id
                  AND escrow.goal_program_id IS NULL AND escrow.currency = 'KES'
                  AND escrow_ledger.code = 'finance:contribution:escrow:branch:' || wallet_notice.branch_id::text
                  AND escrow_ledger.currency = 'KES' AND escrow_ledger.account_type = 'liability'
                  AND escrow_ledger.normal_side = 'credit'
                  AND allocation.participation_id = assignment.participation_id AND command.participation_id = assignment.participation_id
                  AND command.idempotency_key = app.mandate_id AND command.state = 'posted'
                  AND command.funding_basis = 'overdue_savings_recovery'
                  AND command.source_savings_account_id = savings.id AND allocation.source_savings_account_id = savings.id
                  AND command.journal_batch_id = batch.id AND batch.posted_at = app.posted_at
                  AND command.amount_minor = app.applied_minor AND allocation.amount_minor = app.applied_minor
                  AND batch.source_id = command.id AND batch.source_type = '{_PAY_SOURCE}' AND batch.audit_record_id = payment_audit.id
                  AND payment_audit.actor_type = 'system' AND payment_audit.actor_id IS NULL
                  AND payment_audit.action = 'finance.contribution.payment_posted'
                  AND payment_audit.resource_type = 'contribution_cycle' AND payment_audit.resource_id = attempt.cycle_id
                  AND payment_audit.scope_id = notice.group_id AND payment_audit.outcome = 'success'
                  AND payment_audit.details->>'purpose' = 'merry_go_round_savings_recovery'
                  AND application_audit.actor_type = 'system' AND application_audit.actor_id IS NULL
                  AND application_audit.action = 'finance.contribution.mgr.savings_recovery_applied'
                  AND application_audit.resource_type = 'mgr_savings_recovery_application' AND application_audit.resource_id = app.obligation_id
                  AND application_audit.scope_id = notice.group_id AND application_audit.outcome = 'success'
                  AND application_audit.request_id = payment_audit.request_id
                  AND application_audit.details->'amount_minor' = to_jsonb(app.applied_minor)
                  AND application_audit.details->>'terms_sha256' = 'sha256:' || notice.terms_digest
                  AND uvse_mgr_savings_exact_journal(batch.id, savings.ledger_account_id, escrow.ledger_account_id, app.applied_minor)
            );
        $$;

        CREATE FUNCTION uvse_mgr_savings_refund_proven(refund_ref uuid) RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT EXISTS (
                SELECT 1 FROM {_REFUND} refund
                JOIN {_ALLOCATION} payment ON payment.id = refund.payment_allocation_id
                JOIN {_SAVINGS} savings ON savings.id = payment.source_savings_account_id
                JOIN uvse_finance_contribution_escrow escrow ON escrow.id = payment.escrow_account_id
                JOIN {_BATCH} batch ON batch.id = refund.journal_batch_id
                WHERE refund.id = refund_ref AND refund.state = 'posted'
                  AND refund.destination_savings_account_id = payment.source_savings_account_id
                  AND refund.branch_approved_by IS NOT NULL AND refund.owner_approved_by IS NOT NULL
                  AND refund.amount_minor = payment.amount_minor AND payment.refunded_minor = refund.amount_minor
                  AND batch.source_type = '{_REFUND_SOURCE}' AND batch.source_id = refund.id
                  AND uvse_mgr_savings_payment_proven(payment.id)
                  AND uvse_mgr_savings_exact_journal(batch.id, escrow.ledger_account_id, savings.ledger_account_id, refund.amount_minor)
            );
        $$;

        CREATE OR REPLACE FUNCTION uvse_mgr_savings_additional_movement_proven(entry_ref uuid)
        RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT EXISTS (
                SELECT 1 FROM {_ENTRY} entry JOIN {_BATCH} batch ON batch.id = entry.journal_batch_id
                LEFT JOIN {_ALLOCATION} allocation ON allocation.journal_batch_id = batch.id
                LEFT JOIN {_REFUND} refund ON refund.journal_batch_id = batch.id
                WHERE entry.id = entry_ref
                  AND ((entry.direction = 'debit' AND batch.source_type = '{_PAY_SOURCE}'
                        AND uvse_mgr_savings_payment_proven(allocation.id))
                    OR (entry.direction = 'credit' AND batch.source_type = '{_REFUND_SOURCE}'
                        AND uvse_mgr_savings_refund_proven(refund.id)))
            );
        $$;

        CREATE OR REPLACE FUNCTION uvse_mgr_savings_mandate_applied(mandate_ref uuid)
        RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT EXISTS (SELECT 1 FROM {_APPLICATION} WHERE mandate_id = mandate_ref);
        $$;
    """)


def _install_custody_dispatch() -> None:
    op.execute(f"""
        CREATE FUNCTION uvse_guard_mgr_savings_application() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE
            authority record;
            assigned bigint;
            earlier numeric;
        BEGIN
            IF TG_OP <> 'INSERT' THEN
                RAISE EXCEPTION 'MGR savings application is immutable' USING ERRCODE = '23514';
            END IF;
            IF current_setting('transaction_isolation') NOT IN ('read committed', 'read uncommitted') THEN
                RAISE EXCEPTION 'MGR savings recovery requires current authority' USING ERRCODE = '23514';
            END IF;
            PERFORM 1 FROM {_ATTEMPT} WHERE obligation_id = NEW.obligation_id FOR SHARE NOWAIT;
            SELECT mandate.revoked_at, mandate.eligible_at, notice.expires_at, notice.savings_account_id,
                   notice.member_id, notice.membership_id, notice.membership_version, notice.group_id
              INTO authority FROM {_MANDATE} mandate
            JOIN {_NOTICE} notice ON notice.id = mandate.notice_id
            WHERE mandate.id = NEW.mandate_id AND notice.obligation_id = NEW.obligation_id
              AND uvse_mgr_savings_notice_intact(notice)
            FOR UPDATE OF mandate NOWAIT;
            IF NOT FOUND OR authority.revoked_at IS NOT NULL OR authority.expires_at <= clock_timestamp()
                OR authority.eligible_at > clock_timestamp() OR authority.savings_account_id <> NEW.savings_account_id
                OR NOT uvse_finance_group_member_current(
                    authority.membership_id, authority.member_id, authority.group_id, clock_timestamp()
                ) OR NOT EXISTS (
                    SELECT 1 FROM uvse_membership member WHERE member.id = authority.membership_id
                      AND member.version = authority.membership_version
                ) OR NOT EXISTS (
                    SELECT 1 FROM {_ATTEMPT} attempt
                    JOIN uvse_finance_contribution_cycle cycle ON cycle.id = attempt.cycle_id
                    JOIN uvse_finance_contribution_program program ON program.id = cycle.program_id
                    JOIN uvse_finance_merry_go_round_round turn ON turn.cycle_id = cycle.id AND turn.program_id = program.id
                    JOIN uvse_audit_record audit ON audit.id = NEW.audit_id
                    JOIN uvse_durable_job job ON job.id = audit.request_id
                    WHERE attempt.obligation_id = NEW.obligation_id AND cycle.state = 'active'
                      AND cycle.program_id = attempt.program_id AND cycle.due_at < clock_timestamp() AND program.state = 'active'
                      AND program.program_type = 'merry_go_round' AND turn.state = 'collecting'
                      AND program.scope_organization_id = authority.group_id
                      AND job.job_type = 'finance.mgr.savings_recovery' AND job.subject_type = 'mgr_savings_mandate'
                      AND job.subject_id = NEW.mandate_id AND job.scope_id = authority.group_id
                      AND job.status = 'leased' AND job.leased_until > clock_timestamp() AND job.generation = 1
                )
            THEN
                RAISE EXCEPTION 'MGR savings application requires a live, observed mandate'
                    USING ERRCODE = '23514', CONSTRAINT = 'mgr_savings_application_authority';
            END IF;
            PERFORM 1 FROM {_SAVINGS} savings WHERE savings.id = NEW.savings_account_id
                AND savings.state = 'active' FOR UPDATE NOWAIT;
            IF NOT FOUND OR NOT EXISTS (
                SELECT 1 FROM {_ALLOCATION} payment JOIN uvse_finance_contribution_escrow escrow
                  ON escrow.id = payment.escrow_account_id
                JOIN uvse_finance_account account ON account.id = escrow.ledger_account_id
                WHERE payment.id = NEW.allocation_id AND escrow.state = 'active' AND account.state = 'active'
            ) THEN
                RAISE EXCEPTION 'MGR savings application requires active source and escrow custody' USING ERRCODE = '23514';
            END IF;
            SELECT assigned_minor INTO assigned FROM uvse_finance_contribution_cycle_participation
               WHERE id = NEW.obligation_id AND state = 'enrolled' FOR UPDATE NOWAIT;
            SELECT coalesce(sum(previous.amount_minor - previous.refunded_minor), 0) INTO earlier
                FROM {_ALLOCATION} previous JOIN {_ALLOCATION} current_payment ON current_payment.id = NEW.allocation_id
                WHERE previous.cycle_id = current_payment.cycle_id AND previous.participation_id = current_payment.participation_id
                  AND previous.id <> current_payment.id;
            IF assigned IS NULL OR assigned - earlier <> NEW.outstanding_before_minor THEN
                RAISE EXCEPTION 'MGR savings application requires the exact remaining principal' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;

        CREATE FUNCTION uvse_guard_mgr_savings_command() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP <> 'INSERT' AND OLD.funding_basis = 'overdue_savings_recovery' AND (
                TG_OP = 'DELETE' OR OLD.funding_basis IS DISTINCT FROM NEW.funding_basis
                OR (OLD.state = 'posted' AND OLD IS DISTINCT FROM NEW)
            ) THEN
                RAISE EXCEPTION 'MGR savings command and funding basis are immutable' USING ERRCODE = '23514';
            END IF;
            IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
            IF (NEW.funding_basis = 'overdue_savings_recovery') IS DISTINCT FROM EXISTS (
                SELECT 1 FROM uvse_audit_record audit WHERE audit.id = NEW.audit_record_id
                  AND audit.actor_type = 'system' AND audit.actor_id IS NULL AND audit.outcome = 'success'
                  AND audit.action = 'finance.contribution.payment_posted' AND audit.details ->> 'purpose' = 'merry_go_round_savings_recovery'
                  AND audit.resource_type = 'contribution_cycle' AND audit.resource_id = NEW.cycle_id
            ) THEN
                RAISE EXCEPTION 'MGR savings command requires exact system audit and savings basis' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;

        CREATE FUNCTION uvse_guard_mgr_savings_allocation_retention() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF OLD.source_savings_account_id IS NOT NULL AND (
                TG_OP = 'DELETE' OR (to_jsonb(OLD) - 'refunded_minor') IS DISTINCT FROM (to_jsonb(NEW) - 'refunded_minor')
                OR (OLD.refunded_minor <> 0 AND NEW.refunded_minor <> OLD.refunded_minor)
            ) THEN
                RAISE EXCEPTION 'MGR savings payment attribution is immutable' USING ERRCODE = '23514';
            END IF;
            IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
            RETURN NEW;
        END;
        $$;

        CREATE FUNCTION uvse_guard_mgr_savings_refund_retention() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE
            original_savings uuid;
            original_wallet uuid;
        BEGIN
            IF TG_OP = 'TRUNCATE' THEN
                IF EXISTS (SELECT 1 FROM {_REFUND} WHERE destination_savings_account_id IS NOT NULL) THEN
                    RAISE EXCEPTION 'MGR original savings restoration record is immutable' USING ERRCODE = '23514';
                END IF;
                RETURN NULL;
            END IF;
            IF TG_OP <> 'INSERT' AND OLD.destination_savings_account_id IS NOT NULL AND (
                TG_OP = 'DELETE' OR OLD.state = 'posted'
                OR OLD.payment_allocation_id IS DISTINCT FROM NEW.payment_allocation_id
                OR OLD.destination_savings_account_id IS DISTINCT FROM NEW.destination_savings_account_id
            ) THEN
                RAISE EXCEPTION 'MGR original savings restoration record is immutable' USING ERRCODE = '23514';
            END IF;
            IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
            SELECT payment.source_savings_account_id, payment.source_wallet_id INTO original_savings, original_wallet
                FROM {_ALLOCATION} payment JOIN uvse_finance_contribution_program program ON program.id = payment.program_id
                WHERE payment.id = NEW.payment_allocation_id AND program.program_type = 'merry_go_round';
            IF (FOUND AND (NEW.destination_savings_account_id IS DISTINCT FROM original_savings
                           OR NEW.destination_wallet_id IS DISTINCT FROM original_wallet))
                OR (NOT FOUND AND NEW.destination_savings_account_id IS NOT NULL)
            THEN
                RAISE EXCEPTION 'MGR refund must restore its exact original account' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;

        CREATE FUNCTION uvse_guard_mgr_savings_posting() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE
            batch_ref uuid;
            applied uuid;
            restored uuid;
        BEGIN
            IF TG_TABLE_NAME = '{_COMMAND}' THEN
                IF NEW.funding_basis <> 'overdue_savings_recovery' THEN RETURN NULL; END IF;
                SELECT app.allocation_id INTO applied FROM {_APPLICATION} app WHERE app.payment_command_id = NEW.id;
            ELSIF TG_TABLE_NAME = '{_APPLICATION}' THEN
                applied := NEW.allocation_id;
                IF NOT EXISTS (
                    SELECT 1 FROM {_MANDATE} mandate JOIN {_NOTICE} notice ON notice.id = mandate.notice_id
                    WHERE mandate.id = NEW.mandate_id
                      AND uvse_mgr_savings_ordinary_principal(NEW.savings_account_id, notice.member_id) IS NOT NULL
                ) THEN
                    RAISE EXCEPTION 'MGR savings application requires recognized ordinary principal' USING ERRCODE = '23514';
                END IF;
            ELSIF TG_TABLE_NAME = '{_ALLOCATION}' THEN
                applied := NEW.id;
                IF NEW.refunded_minor > 0 AND NOT EXISTS (
                    SELECT 1 FROM {_REFUND} refund WHERE refund.payment_allocation_id = NEW.id
                      AND refund.amount_minor = NEW.refunded_minor AND uvse_mgr_savings_refund_proven(refund.id)
                ) THEN
                    RAISE EXCEPTION 'MGR savings refund counter requires its exact posted restoration' USING ERRCODE = '23514';
                END IF;
            ELSIF TG_TABLE_NAME = '{_REFUND}' THEN
                IF NEW.destination_savings_account_id IS NULL OR NEW.state <> 'posted' THEN RETURN NULL; END IF;
                restored := NEW.id;
            ELSE
                IF TG_TABLE_NAME = '{_BATCH}' THEN batch_ref := NEW.id; ELSE batch_ref := NEW.journal_batch_id; END IF;
                SELECT CASE WHEN source_type = '{_PAY_SOURCE}' THEN source_id END,
                       CASE WHEN source_type = '{_REFUND_SOURCE}' THEN source_id END INTO applied, restored
                  FROM {_BATCH} WHERE id = batch_ref;
                IF applied IS NULL AND restored IS NULL THEN RETURN NULL; END IF;
                IF applied IS NOT NULL THEN
                    SELECT allocation_id INTO applied FROM {_APPLICATION} WHERE payment_command_id = applied;
                END IF;
            END IF;
            IF NOT (coalesce(uvse_mgr_savings_payment_proven(applied), false)
                    OR coalesce(uvse_mgr_savings_refund_proven(restored), false)) THEN
                RAISE EXCEPTION 'MGR savings journal requires exact authorized application or restoration' USING ERRCODE = '23514';
            END IF;
            IF restored IS NOT NULL THEN
                PERFORM savings.id FROM {_SAVINGS} savings JOIN {_REFUND} refund
                    ON refund.destination_savings_account_id = savings.id WHERE refund.id = restored FOR UPDATE OF savings;
                IF NOT EXISTS (
                    SELECT 1 FROM {_REFUND} refund JOIN {_ALLOCATION} payment ON payment.id = refund.payment_allocation_id
                    WHERE refund.id = restored AND uvse_mgr_savings_ordinary_principal(
                        refund.destination_savings_account_id, payment.payer_identity_id
                    ) IS NOT NULL
                ) THEN
                    RAISE EXCEPTION 'MGR savings restoration requires a valid ordinary principal projection' USING ERRCODE = '23514';
                END IF;
            END IF;
            RETURN NULL;
        END;
        $$;

        CREATE TRIGGER mgr_savings_application_guard BEFORE INSERT OR UPDATE OR DELETE ON {_APPLICATION}
            FOR EACH ROW EXECUTE FUNCTION uvse_guard_mgr_savings_application();
        CREATE TRIGGER mgr_savings_application_retained BEFORE TRUNCATE ON {_APPLICATION}
            FOR EACH STATEMENT EXECUTE FUNCTION uvse_guard_mgr_savings_application();
        CREATE TRIGGER mgr_savings_command_guard BEFORE INSERT OR UPDATE OR DELETE ON {_COMMAND}
            FOR EACH ROW EXECUTE FUNCTION uvse_guard_mgr_savings_command();
        CREATE CONSTRAINT TRIGGER mgr_savings_application_proof AFTER INSERT ON {_APPLICATION}
            DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION uvse_guard_mgr_savings_posting();
        CREATE CONSTRAINT TRIGGER mgr_savings_command_proof AFTER INSERT OR UPDATE ON {_COMMAND}
            DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.source_savings_account_id IS NOT NULL)
            EXECUTE FUNCTION uvse_guard_mgr_savings_posting();
        CREATE TRIGGER mgr_savings_allocation_retention BEFORE UPDATE OR DELETE ON {_ALLOCATION}
            FOR EACH ROW EXECUTE FUNCTION uvse_guard_mgr_savings_allocation_retention();
        CREATE TRIGGER mgr_savings_refund_retention BEFORE INSERT OR UPDATE OR DELETE ON {_REFUND}
            FOR EACH ROW EXECUTE FUNCTION uvse_guard_mgr_savings_refund_retention();
        CREATE TRIGGER mgr_savings_refund_not_truncated BEFORE TRUNCATE ON {_REFUND}
            FOR EACH STATEMENT EXECUTE FUNCTION uvse_guard_mgr_savings_refund_retention();
        CREATE CONSTRAINT TRIGGER mgr_savings_allocation_proof AFTER INSERT OR UPDATE ON {_ALLOCATION}
            DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.source_savings_account_id IS NOT NULL)
            EXECUTE FUNCTION uvse_guard_mgr_savings_posting();
        CREATE CONSTRAINT TRIGGER mgr_savings_refund_proof AFTER INSERT OR UPDATE ON {_REFUND}
            DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.destination_savings_account_id IS NOT NULL)
            EXECUTE FUNCTION uvse_guard_mgr_savings_posting();
        CREATE CONSTRAINT TRIGGER mgr_savings_batch_proof AFTER INSERT ON {_BATCH}
            DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.source_type IN ('{_PAY_SOURCE}','{_REFUND_SOURCE}'))
            EXECUTE FUNCTION uvse_guard_mgr_savings_posting();
        CREATE CONSTRAINT TRIGGER mgr_savings_entry_proof AFTER INSERT ON {_ENTRY}
            DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION uvse_guard_mgr_savings_posting();
    """)


def _install_payout_hold(*, allow_savings: bool) -> None:
    join = "LEFT" if allow_savings else "INNER"
    qualifying_source = (
        "command.funding_basis = 'overdue_wallet_recovery' AND command.state = 'posted' "
        "AND attempt.applied_minor > 0"
    )
    if allow_savings:
        qualifying_source += f"""
            OR EXISTS (
                SELECT 1 FROM {_APPLICATION} savings WHERE savings.obligation_id = attempt.obligation_id
                  AND uvse_mgr_savings_payment_proven(savings.allocation_id)
            )
            OR uvse_mgr_cbo_payout_recovery_proven(attempt.obligation_id)
        """
    op.execute(f"""
        CREATE OR REPLACE FUNCTION uvse_mgr_recovery_payout_hold() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP = 'DELETE' THEN
                IF OLD.recovery_hold_audit_id IS NOT NULL THEN
                    RAISE EXCEPTION 'MGR recovery payout hold is immutable' USING ERRCODE = '23514';
                END IF;
                RETURN OLD;
            END IF;
            IF TG_OP = 'UPDATE' AND OLD.recovery_hold_audit_id IS NOT NULL AND (
                ROW(NEW.id, NEW.cycle_id, NEW.beneficiary_identity_id, NEW.beneficiary_organization_id,
                    NEW.amount_minor, NEW.recovery_hold_audit_id)
                IS DISTINCT FROM
                ROW(OLD.id, OLD.cycle_id, OLD.beneficiary_identity_id, OLD.beneficiary_organization_id,
                    OLD.amount_minor, OLD.recovery_hold_audit_id)
                OR (OLD.state = 'rejected' AND NEW IS DISTINCT FROM OLD)
                OR (NEW.state <> OLD.state AND NEW.state <> 'rejected')
            ) THEN
                RAISE EXCEPTION 'MGR recovery payout hold is immutable' USING ERRCODE = '23514';
            END IF;
            IF NEW.recovery_hold_audit_id IS NOT NULL AND (
                NEW.state NOT IN ('held_for_review','rejected') OR NEW.journal_batch_id IS NOT NULL
                OR NEW.posted_at IS NOT NULL OR NEW.destination_wallet_id IS NOT NULL
                OR NEW.beneficiary_organization_id IS NOT NULL OR NEW.beneficiary_identity_id IS NULL
                OR EXISTS (
                    SELECT 1 FROM uvse_finance_journal_batch journal
                    WHERE journal.source_type = 'finance.contribution.payout' AND journal.source_id = NEW.id
                )
                OR (TG_OP = 'INSERT' AND NEW.state <> 'held_for_review')
                OR (TG_OP = 'UPDATE' AND OLD.recovery_hold_audit_id IS NULL AND NEW.state <> 'held_for_review')
                OR NOT EXISTS (
                    SELECT 1 FROM uvse_audit_record audit
                    JOIN uvse_finance_contribution_cycle cycle ON cycle.id = NEW.cycle_id
                    JOIN uvse_finance_contribution_program program ON program.id = cycle.program_id
                    JOIN uvse_finance_merry_go_round_round turn ON turn.cycle_id = cycle.id
                    JOIN uvse_finance_merry_go_round_recipient recipient ON recipient.id = turn.recipient_id
                    JOIN {_ATTEMPT} attempt ON attempt.cycle_id = cycle.id AND attempt.member_id = recipient.identity_id
                    {join} JOIN {_ALLOCATION} payment ON payment.id = attempt.allocation_id
                    {join} JOIN {_COMMAND} command ON command.id = payment.payment_command_id
                    WHERE audit.id = NEW.recovery_hold_audit_id
                      AND audit.action = 'finance.contribution.payout_held_for_review'
                      AND audit.actor_type = 'system' AND audit.actor_id IS NULL AND audit.outcome = 'success'
                      AND audit.resource_type = 'contribution_cycle' AND audit.resource_id = NEW.cycle_id
                      AND audit.scope_id = program.scope_organization_id
                      AND audit.details->>'reason_code' = 'recipient_recovery_funding'
                      AND program.program_type = 'merry_go_round' AND recipient.program_id = program.id
                      AND recipient.identity_id = NEW.beneficiary_identity_id
                      AND ({qualifying_source})
                      AND NEW.amount_minor = (
                          SELECT sum(split.cycle_pot_minor)
                          FROM uvse_finance_merry_go_round_obligation_allocation split
                          WHERE split.cycle_id = NEW.cycle_id
                      )
                )
            ) THEN
                RAISE EXCEPTION 'MGR recovery payout hold is unproved or already issued' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;
    """)


def downgrade() -> None:
    op.execute(f"""
        DO $$ BEGIN
            IF EXISTS (SELECT 1 FROM {_APPLICATION}) THEN
                RAISE EXCEPTION 'MGR savings recovery applications require retention before downgrade';
            END IF;
        END $$;
        DROP TRIGGER mgr_savings_entry_proof ON {_ENTRY};
        DROP TRIGGER mgr_savings_batch_proof ON {_BATCH};
        DROP TRIGGER mgr_savings_refund_proof ON {_REFUND};
        DROP TRIGGER mgr_savings_refund_retention ON {_REFUND};
        DROP TRIGGER mgr_savings_refund_not_truncated ON {_REFUND};
        DROP TRIGGER mgr_savings_allocation_proof ON {_ALLOCATION};
        DROP TRIGGER mgr_savings_allocation_retention ON {_ALLOCATION};
        DROP TRIGGER mgr_savings_command_proof ON {_COMMAND};
        DROP TRIGGER mgr_savings_command_guard ON {_COMMAND};
        CREATE OR REPLACE FUNCTION uvse_mgr_savings_additional_movement_proven(entry_ref uuid)
            RETURNS boolean LANGUAGE sql STABLE AS $$ SELECT false $$;
        CREATE OR REPLACE FUNCTION uvse_mgr_savings_mandate_applied(mandate_ref uuid)
            RETURNS boolean LANGUAGE sql STABLE AS $$ SELECT false $$;
    """)
    _install_payout_hold(allow_savings=False)
    op.execute("DROP FUNCTION uvse_mgr_cbo_payout_recovery_proven(uuid)")
    op.drop_table(_APPLICATION)
    op.execute("DROP FUNCTION uvse_guard_mgr_savings_posting()")
    op.execute("DROP FUNCTION uvse_guard_mgr_savings_allocation_retention()")
    op.execute("DROP FUNCTION uvse_guard_mgr_savings_refund_retention()")
    op.execute("DROP FUNCTION uvse_guard_mgr_savings_application()")
    op.execute("DROP FUNCTION uvse_guard_mgr_savings_command()")
    op.execute("DROP FUNCTION uvse_mgr_savings_refund_proven(uuid)")
    op.execute("DROP FUNCTION uvse_mgr_savings_payment_proven(uuid)")
    op.execute("DROP FUNCTION uvse_mgr_savings_exact_journal(uuid, uuid, uuid, bigint)")
    op.drop_constraint("destination", _REFUND, type_="check")
    op.drop_constraint("source", _ALLOCATION, type_="check")
    op.drop_constraint("funding_basis", _COMMAND, type_="check")
    op.create_check_constraint(
        "funding_basis", _COMMAND, "funding_basis IN ('owner_wallet','overdue_wallet_recovery')"
    )
    for table, wallet, savings in reversed(_SOURCE_FIELDS):
        op.alter_column(table, wallet, nullable=False, existing_type=sa.Uuid())
        op.drop_column(table, savings)
