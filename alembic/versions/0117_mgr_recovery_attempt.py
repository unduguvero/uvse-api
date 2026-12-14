"""Bind one MGR recovery strike and any payment to exact post-grace authority."""

from collections.abc import Sequence
from uuid import UUID

import sqlalchemy as sa

from alembic import op

revision: str = "0117_mgr_recovery_attempt"
down_revision: str | None = "0115_mgr_recovery_notice_mandate"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_ATTEMPT = "uvse_finance_mgr_recovery_attempt"
_COMMAND = "uvse_finance_contribution_payment_command"
_ALLOCATION = "uvse_finance_contribution_payment_allocation"
_PROOF = "uvse_mgr_recovery_attempt_proof"
_PAYMENT = "uvse_mgr_recovery_payment_proof"
_RETAIN = "uvse_mgr_recovery_retain_allocation"


def _reference(
    name: str, target: str, *, primary: bool = False, nullable: bool = False
) -> sa.Column[UUID]:
    return sa.Column(
        name,
        sa.Uuid(),
        sa.ForeignKey(target, ondelete="RESTRICT"),
        primary_key=primary,
        nullable=nullable,
    )


def upgrade() -> None:
    op.add_column(
        _COMMAND,
        sa.Column("funding_basis", sa.String(32), nullable=False, server_default="owner_wallet"),
    )
    op.create_check_constraint(
        "funding_basis", _COMMAND, "funding_basis IN ('owner_wallet','overdue_wallet_recovery')"
    )
    op.create_table(
        _ATTEMPT,
        _reference("obligation_id", "uvse_finance_mgr_recovery_notice.obligation_id", primary=True),
        _reference("mandate_id", "uvse_finance_mgr_recovery_mandate.id"),
        _reference("program_id", "uvse_finance_contribution_program.id"),
        _reference("cycle_id", "uvse_finance_contribution_cycle.id"),
        _reference("member_id", "uvse_identity.id"),
        _reference("wallet_id", "uvse_finance_wallet.id"),
        sa.Column("rotation_number", sa.Integer(), nullable=False),
        sa.Column("submitted_minor", sa.BigInteger(), nullable=False),
        sa.Column("outstanding_before_minor", sa.BigInteger(), nullable=False),
        sa.Column("eligible_minor", sa.BigInteger(), nullable=False),
        sa.Column("applied_minor", sa.BigInteger(), nullable=False),
        sa.Column("remaining_minor", sa.BigInteger(), nullable=False),
        sa.Column("reason", sa.String(24), nullable=False),
        sa.Column("evaluated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("attempted_at", sa.DateTime(timezone=True), nullable=False),
        _reference("audit_record_id", "uvse_audit_record.id"),
        _reference("allocation_id", f"{_ALLOCATION}.id", nullable=True),
        _reference("debit_limit_policy_id", "uvse_finance_debit_limit_policy.id", nullable=True),
        sa.UniqueConstraint("cycle_id", "member_id", name="uq_mgr_recovery_strike_member_cycle"),
        sa.UniqueConstraint("mandate_id"),
        sa.UniqueConstraint("audit_record_id"),
        sa.UniqueConstraint("allocation_id"),
        sa.CheckConstraint(
            "submitted_minor > 0 AND outstanding_before_minor > 0 "
            "AND eligible_minor >= 0 AND eligible_minor <= submitted_minor "
            "AND eligible_minor <= outstanding_before_minor AND applied_minor = eligible_minor "
            "AND remaining_minor = outstanding_before_minor - applied_minor",
            name="amounts",
        ),
        sa.CheckConstraint(
            "(applied_minor > 0 AND allocation_id IS NOT NULL AND reason = 'collected') OR "
            "(applied_minor = 0 AND allocation_id IS NULL AND reason IN "
            "('wallet_frozen','no_available_funds','debit_limit_exhausted'))",
            name="result",
        ),
        sa.CheckConstraint(
            "rotation_number > 0 AND evaluated_at <= attempted_at", name="chronology"
        ),
    )
    op.create_index(
        "ix_mgr_recovery_strike_rotation", _ATTEMPT, ["program_id", "member_id", "rotation_number"]
    )
    _guard_attempt()
    _guard_payment()


def _guard_attempt() -> None:
    op.execute(f"""
        CREATE FUNCTION {_PROOF}() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE checked_at timestamptz := clock_timestamp();
        BEGIN
            IF TG_OP <> 'INSERT' THEN
                RAISE EXCEPTION 'MGR recovery attempt history is immutable' USING ERRCODE = '23514';
            END IF;
            IF NEW.attempted_at > checked_at OR NOT EXISTS (
                SELECT 1
                FROM uvse_finance_mgr_recovery_mandate mandate
                JOIN uvse_finance_mgr_recovery_visibility visible ON visible.obligation_id = mandate.obligation_id
                JOIN uvse_finance_mgr_recovery_notice notice ON notice.obligation_id = mandate.obligation_id
                JOIN uvse_finance_contribution_cycle_participation snapshot ON snapshot.id = notice.obligation_id
                JOIN uvse_finance_contribution_participation participant ON participant.id = notice.participation_id
                JOIN uvse_finance_contribution_cycle cycle ON cycle.id = notice.cycle_id
                JOIN uvse_finance_contribution_program program ON program.id = cycle.program_id
                JOIN uvse_finance_merry_go_round_round turn ON turn.id = notice.round_id
                JOIN uvse_finance_merry_go_round_recipient assigned ON assigned.id = turn.recipient_id
                JOIN uvse_finance_merry_go_round_recipient roster
                  ON roster.program_id = program.id AND roster.rotation_number = assigned.rotation_number
                 AND roster.identity_id = notice.member_id AND roster.membership_id = notice.membership_id
                JOIN uvse_membership membership ON membership.id = notice.membership_id
                JOIN uvse_finance_wallet wallet ON wallet.id = mandate.wallet_id
                JOIN uvse_finance_wallet_balance balance ON balance.wallet_id = wallet.id
                JOIN uvse_finance_account wallet_account ON wallet_account.id = wallet.ledger_account_id
                JOIN uvse_finance_contribution_escrow escrow ON escrow.id = notice.escrow_id
                JOIN uvse_finance_account escrow_account ON escrow_account.id = escrow.ledger_account_id
                JOIN uvse_audit_record audit ON audit.id = NEW.audit_record_id
                JOIN uvse_durable_job job ON job.id = audit.request_id
                WHERE mandate.id = NEW.mandate_id AND mandate.obligation_id = NEW.obligation_id
                  AND mandate.member_id = NEW.member_id AND mandate.wallet_id = NEW.wallet_id
                  AND mandate.revoked_at IS NULL AND mandate.maximum_minor = NEW.submitted_minor
                  AND mandate.outstanding_minor = NEW.outstanding_before_minor
                  AND NEW.evaluated_at >= greatest(mandate.authorized_at, mandate.eligible_at)
                  AND mandate.eligible_at = visible.observed_at + interval '24 hours'
                  AND visible.observed_at >= notice.inbox_created_at AND visible.observed_at > notice.due_at
                  AND NEW.attempted_at < mandate.expires_at AND checked_at < mandate.expires_at
                  AND notice.program_id = NEW.program_id AND notice.cycle_id = NEW.cycle_id
                  AND notice.member_id = NEW.member_id AND notice.due_at < NEW.evaluated_at
                  AND uvse_mgr_recovery_inbox_intact(notice.obligation_id)
                  AND snapshot.assigned_minor = mandate.assigned_minor AND snapshot.state = 'enrolled'
                  AND snapshot.cycle_id = cycle.id AND snapshot.participation_id = participant.id
                  AND participant.state = 'approved' AND participant.target_type = 'member'
                  AND participant.program_id = program.id AND participant.identity_id = notice.member_id
                  AND cycle.state = 'active' AND cycle.due_at = notice.due_at
                  AND cycle.escrow_account_id = escrow.id
                  AND program.state = 'active' AND program.program_type = 'merry_go_round'
                  AND program.scope_organization_id = notice.group_id
                  AND turn.state = 'collecting' AND turn.cycle_id = cycle.id AND turn.program_id = program.id
                  AND assigned.program_id = program.id AND assigned.rotation_number = NEW.rotation_number
                  AND membership.version = mandate.membership_version
                  AND uvse_finance_group_member_current(
                      notice.membership_id, notice.member_id, notice.group_id, checked_at
                  )
                  AND NOT EXISTS (
                      SELECT 1 FROM uvse_finance_merry_go_round_exit departure
                      WHERE departure.recipient_id = roster.id
                  )
                  AND uvse_mgr_penalty_group_current(notice.group_id)
                  AND wallet.identity_id = NEW.member_id AND wallet.organization_id IS NULL
                  AND wallet.purpose = 'personal' AND wallet.currency = 'KES'
                  AND wallet_account.account_type = 'liability' AND wallet_account.normal_side = 'credit'
                  AND wallet_account.state = 'active' AND wallet_account.currency = 'KES'
                  AND escrow.branch_organization_id = notice.branch_id
                  AND escrow.state = 'active' AND escrow_account.state = 'active'
                  AND escrow_account.account_type = 'liability' AND escrow_account.normal_side = 'credit'
                  AND escrow_account.currency = 'KES'
                  AND (NEW.debit_limit_policy_id IS NULL OR EXISTS (
                      SELECT 1 FROM uvse_finance_debit_limit_policy policy
                      WHERE policy.id = NEW.debit_limit_policy_id AND policy.published_at <= NEW.evaluated_at
                  ))
                  AND (
                    (wallet.state = 'frozen' AND NEW.reason = 'wallet_frozen')
                    OR (wallet.state = 'active' AND NEW.reason = 'collected')
                    OR (wallet.state = 'active' AND NEW.reason = 'no_available_funds'
                        AND balance.posted_minor = balance.held_minor)
                    OR (wallet.state = 'active' AND NEW.reason = 'debit_limit_exhausted'
                        AND balance.posted_minor > balance.held_minor AND NEW.debit_limit_policy_id IS NOT NULL)
                  )
                  AND snapshot.assigned_minor - (
                      SELECT coalesce(sum(a.amount_minor), 0) FROM {_ALLOCATION} a
                      WHERE a.cycle_id = cycle.id AND a.participation_id = participant.id
                  ) = NEW.remaining_minor
                  AND audit.actor_type = 'system' AND audit.actor_id IS NULL AND audit.outcome = 'success'
                  AND audit.action = 'finance.contribution.mgr.recovery_attempted'
                  AND audit.resource_type = 'mgr_recovery_attempt' AND audit.resource_id = NEW.obligation_id
                  AND audit.scope_id = notice.group_id AND audit.details->>'reason_code' = NEW.reason
                  AND audit.details->>'source_wallet_id' = wallet.id::text
                  AND audit.details->>'rotation_number' = NEW.rotation_number::text
                  AND job.job_type = 'finance.mgr.wallet_recovery' AND job.subject_type = 'mgr_recovery_mandate'
                  AND job.subject_id = mandate.id AND job.scope_id = notice.group_id AND job.generation = 1
                  AND job.status = 'leased' AND job.leased_until > checked_at
            ) THEN
                RAISE EXCEPTION 'MGR recovery lacks exact authorized post-grace attempt evidence'
                    USING ERRCODE = '23514';
            END IF;
            IF NEW.applied_minor > 0 AND NOT EXISTS (
                SELECT 1 FROM {_ALLOCATION} allocation
                JOIN uvse_finance_mgr_recovery_notice notice ON notice.obligation_id = NEW.obligation_id
                JOIN {_COMMAND} payment ON payment.id = allocation.payment_command_id
                JOIN uvse_finance_journal_batch journal ON journal.id = allocation.journal_batch_id
                JOIN uvse_audit_record payment_audit ON payment_audit.id = payment.audit_record_id
                JOIN uvse_audit_record attempt_audit ON attempt_audit.id = NEW.audit_record_id
                JOIN uvse_finance_wallet wallet ON wallet.id = NEW.wallet_id
                JOIN uvse_finance_contribution_escrow escrow ON escrow.id = notice.escrow_id
                WHERE allocation.id = NEW.allocation_id AND allocation.program_id = NEW.program_id
                  AND allocation.cycle_id = NEW.cycle_id AND allocation.participation_id = notice.participation_id
                  AND allocation.escrow_account_id = escrow.id AND allocation.source_wallet_id = wallet.id
                  AND allocation.payer_identity_id = NEW.member_id AND allocation.amount_minor = NEW.applied_minor
                  AND payment.state = 'posted' AND payment.funding_basis = 'overdue_wallet_recovery'
                  AND payment.cycle_id = NEW.cycle_id AND payment.participation_id = notice.participation_id
                  AND payment.source_wallet_id = wallet.id AND payment.payer_identity_id = NEW.member_id
                  AND payment.amount_minor = NEW.applied_minor AND payment.idempotency_key = NEW.mandate_id
                  AND payment.journal_batch_id = journal.id
                  AND payment_audit.request_id = attempt_audit.request_id
                  AND journal.source_type = 'finance.contribution.payment' AND journal.source_id = payment.id
                  AND journal.audit_record_id = payment_audit.id
                  AND journal.posted_at >= NEW.evaluated_at AND journal.posted_at <= NEW.attempted_at
                  AND (SELECT count(*) FROM uvse_finance_journal_entry WHERE journal_batch_id = journal.id) = 2
                  AND EXISTS (
                      SELECT 1 FROM uvse_finance_journal_entry WHERE journal_batch_id = journal.id
                        AND account_id = wallet.ledger_account_id AND direction = 'debit'
                        AND amount_minor = NEW.applied_minor
                  )
                  AND EXISTS (
                      SELECT 1 FROM uvse_finance_journal_entry WHERE journal_batch_id = journal.id
                        AND account_id = escrow.ledger_account_id AND direction = 'credit'
                        AND amount_minor = NEW.applied_minor
                  )
            ) THEN
                RAISE EXCEPTION 'MGR recovery lacks its exact owner-wallet journal' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$
    """)
    op.execute(f"""
        CREATE TRIGGER {_PROOF} BEFORE INSERT OR UPDATE OR DELETE ON {_ATTEMPT}
        FOR EACH ROW EXECUTE FUNCTION {_PROOF}();
        CREATE TRIGGER {_PROOF}_truncate BEFORE TRUNCATE ON {_ATTEMPT}
        FOR EACH STATEMENT EXECUTE FUNCTION {_PROOF}();
    """)


def _guard_payment() -> None:
    op.execute(f"""
        CREATE FUNCTION {_PAYMENT}_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP = 'UPDATE' AND (
                OLD.funding_basis <> NEW.funding_basis OR
                (OLD.funding_basis = 'overdue_wallet_recovery' AND OLD.state = 'posted'
                 AND OLD IS DISTINCT FROM NEW)
            ) THEN
                RAISE EXCEPTION 'MGR recovery payment basis is immutable' USING ERRCODE = '23514';
            END IF;
            IF (NEW.funding_basis = 'overdue_wallet_recovery') IS DISTINCT FROM EXISTS (
                SELECT 1 FROM uvse_audit_record audit
                WHERE audit.id = NEW.audit_record_id AND audit.actor_type = 'system'
                  AND audit.actor_id IS NULL AND audit.outcome = 'success'
                  AND audit.action = 'finance.contribution.payment_posted'
                  AND audit.resource_type = 'contribution_cycle' AND audit.resource_id = NEW.cycle_id
                  AND audit.details->>'purpose' = 'merry_go_round_wallet_recovery'
            ) THEN
                RAISE EXCEPTION 'MGR recovery payment basis lacks exact system audit' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE TRIGGER {_PAYMENT}_immutable BEFORE INSERT OR UPDATE ON {_COMMAND}
        FOR EACH ROW EXECUTE FUNCTION {_PAYMENT}_immutable();
        CREATE FUNCTION {_PAYMENT}() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF NEW.funding_basis = 'overdue_wallet_recovery' AND NOT EXISTS (
                SELECT 1 FROM {_ATTEMPT} attempt JOIN {_ALLOCATION} allocation
                  ON allocation.id = attempt.allocation_id
                WHERE attempt.mandate_id = NEW.idempotency_key AND allocation.payment_command_id = NEW.id
                  AND attempt.applied_minor > 0
            ) THEN
                RAISE EXCEPTION 'MGR recovery payment lacks a qualifying attempt' USING ERRCODE = '23514';
            END IF;
            RETURN NULL;
        END;
        $$;
        CREATE CONSTRAINT TRIGGER {_PAYMENT} AFTER INSERT OR UPDATE ON {_COMMAND}
        DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION {_PAYMENT}();
        CREATE FUNCTION {_RETAIN}() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF (to_jsonb(NEW) - 'refunded_minor') IS DISTINCT FROM (to_jsonb(OLD) - 'refunded_minor')
               AND EXISTS (SELECT 1 FROM {_ATTEMPT} attempt WHERE attempt.allocation_id = OLD.id) THEN
                RAISE EXCEPTION 'MGR recovery allocation evidence is immutable' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE TRIGGER {_RETAIN} BEFORE UPDATE ON {_ALLOCATION}
        FOR EACH ROW EXECUTE FUNCTION {_RETAIN}();
    """)


def downgrade() -> None:
    op.execute(f"LOCK TABLE {_ATTEMPT} IN ACCESS EXCLUSIVE MODE")
    if op.get_bind().scalar(sa.text(f"SELECT EXISTS (SELECT 1 FROM {_ATTEMPT})")):
        raise RuntimeError("MGR recovery attempt history prevents downgrade")
    op.execute(f"DROP TRIGGER {_RETAIN} ON {_ALLOCATION}")
    op.execute(f"DROP FUNCTION {_RETAIN}()")
    op.execute(f"DROP TRIGGER {_PAYMENT} ON {_COMMAND}")
    op.execute(f"DROP FUNCTION {_PAYMENT}()")
    op.execute(f"DROP TRIGGER {_PAYMENT}_immutable ON {_COMMAND}")
    op.execute(f"DROP FUNCTION {_PAYMENT}_immutable()")
    op.execute(f"DROP TRIGGER {_PROOF}_truncate ON {_ATTEMPT}")
    op.execute(f"DROP TRIGGER {_PROOF} ON {_ATTEMPT}")
    op.execute(f"DROP FUNCTION {_PROOF}()")
    op.drop_table(_ATTEMPT)
    op.drop_column(_COMMAND, "funding_basis")
