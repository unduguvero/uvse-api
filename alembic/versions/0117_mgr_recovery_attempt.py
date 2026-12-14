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
_PAYOUT = "uvse_finance_contribution_payout"
_HOLD = "uvse_mgr_recovery_payout_hold"
_REJECT = "mgr_recovery_payout_rejection_guard"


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
    _guard_recovery_hold()
    _guard_consumed_mandate()
    _install_wallet_priority()
    _install_activation_proof()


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


def _guard_consumed_mandate() -> None:
    op.execute(f"""
        CREATE FUNCTION uvse_mgr_recovery_mandate_not_consumed() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF EXISTS (SELECT 1 FROM {_ATTEMPT} attempt WHERE attempt.obligation_id = NEW.obligation_id)
            THEN
                RAISE EXCEPTION 'MGR recovery obligation already has a terminal attempt'
                    USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE TRIGGER uvse_mgr_recovery_mandate_not_consumed
        BEFORE INSERT OR UPDATE ON uvse_finance_mgr_recovery_mandate
        FOR EACH ROW EXECUTE FUNCTION uvse_mgr_recovery_mandate_not_consumed();
    """)


def _guard_recovery_hold() -> None:
    op.add_column(_PAYOUT, sa.Column("recovery_hold_audit_id", sa.Uuid(), nullable=True))
    op.create_foreign_key(
        op.f(f"fk_{_PAYOUT}_recovery_hold_audit_id_uvse_audit_record"),
        _PAYOUT,
        "uvse_audit_record",
        ["recovery_hold_audit_id"],
        ["id"],
        ondelete="RESTRICT",
    )
    op.create_unique_constraint(
        op.f(f"uq_{_PAYOUT}_recovery_hold_audit_id"), _PAYOUT, ["recovery_hold_audit_id"]
    )
    op.drop_constraint(op.f(f"ck_{_PAYOUT}_destination_wallet_hold"), _PAYOUT, type_="check")
    op.create_check_constraint(
        "destination_wallet_hold",
        _PAYOUT,
        "destination_wallet_id IS NOT NULL OR state = 'held_for_review' OR "
        "(state = 'rejected' AND recovery_hold_audit_id IS NOT NULL)",
    )
    op.execute(f"""
        CREATE FUNCTION {_HOLD}() RETURNS trigger LANGUAGE plpgsql AS $$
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
                    JOIN {_ALLOCATION} payment ON payment.id = attempt.allocation_id
                    JOIN {_COMMAND} command ON command.id = payment.payment_command_id
                    WHERE audit.id = NEW.recovery_hold_audit_id
                      AND audit.action = 'finance.contribution.payout_held_for_review'
                      AND audit.actor_type = 'system' AND audit.actor_id IS NULL AND audit.outcome = 'success'
                      AND audit.resource_type = 'contribution_cycle' AND audit.resource_id = NEW.cycle_id
                      AND audit.scope_id = program.scope_organization_id
                      AND audit.details->>'reason_code' = 'recipient_recovery_funding'
                      AND program.program_type = 'merry_go_round' AND recipient.program_id = program.id
                      AND recipient.identity_id = NEW.beneficiary_identity_id
                      AND command.funding_basis = 'overdue_wallet_recovery' AND command.state = 'posted'
                      AND attempt.applied_minor > 0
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
        CREATE TRIGGER {_HOLD} BEFORE INSERT OR UPDATE OR DELETE ON {_PAYOUT}
        FOR EACH ROW EXECUTE FUNCTION {_HOLD}();
        CREATE FUNCTION {_REJECT}() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF NOT EXISTS (
                SELECT 1 FROM uvse_finance_contribution_cycle cycle
                JOIN uvse_finance_mgr_reversal_case reversal ON reversal.cycle_id = cycle.id
                JOIN uvse_audit_record audit ON audit.id = reversal.posted_audit_id
                WHERE cycle.id = NEW.cycle_id AND cycle.state = 'cancelled'
                  AND reversal.state = 'posted' AND reversal.posted_at = cycle.ended_at
                  AND audit.action = 'finance.contribution.mgr_reversal_posted'
                  AND NOT EXISTS (
                      SELECT 1 FROM uvse_finance_journal_batch journal
                      WHERE journal.source_type = 'finance.contribution.payout' AND journal.source_id = NEW.id
                  )
                  AND (SELECT count(*) FROM uvse_finance_mgr_reversal_approval approval
                       WHERE approval.case_id = reversal.id) = 2
                  AND NOT EXISTS (
                      SELECT 1 FROM uvse_finance_contribution_cycle newer
                      WHERE newer.program_id = cycle.program_id AND newer.cycle_number > cycle.cycle_number
                  )
            ) THEN
                RAISE EXCEPTION 'Recovery hold rejection requires a complete current-turn reversal'
                    USING ERRCODE = '23514', CONSTRAINT = '{_REJECT}';
            END IF;
            RETURN NULL;
        END;
        $$;
        CREATE CONSTRAINT TRIGGER {_REJECT} AFTER UPDATE ON {_PAYOUT}
        DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
        WHEN (OLD.state = 'held_for_review' AND NEW.state = 'rejected'
              AND NEW.recovery_hold_audit_id IS NOT NULL)
        EXECUTE FUNCTION {_REJECT}();
    """)


def _install_wallet_priority() -> None:
    op.execute(f"""
        CREATE FUNCTION uvse_mgr_wallet_recovery_priority(
            wallet_ref uuid, checked_at timestamptz, require_policy boolean
        ) RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT EXISTS (
                SELECT 1 FROM uvse_finance_mgr_recovery_mandate mandate
                JOIN uvse_finance_mgr_recovery_notice notice ON notice.obligation_id = mandate.obligation_id
                JOIN uvse_finance_mgr_recovery_visibility visible ON visible.obligation_id = mandate.obligation_id
                JOIN LATERAL uvse_mgr_recovery_obligation(mandate.obligation_id) actual ON true
                JOIN uvse_finance_contribution_cycle cycle ON cycle.id = actual.cycle_id
                JOIN uvse_finance_contribution_program program ON program.id = actual.program_id
                JOIN uvse_finance_contribution_cycle_participation snapshot ON snapshot.id = notice.obligation_id
                JOIN uvse_finance_merry_go_round_round turn ON turn.id = actual.round_id
                JOIN uvse_finance_merry_go_round_recipient scheduled ON scheduled.id = turn.recipient_id
                JOIN uvse_finance_merry_go_round_recipient roster
                  ON roster.program_id = program.id AND roster.rotation_number = scheduled.rotation_number
                 AND roster.identity_id = notice.member_id AND roster.membership_id = notice.membership_id
                JOIN uvse_membership membership ON membership.id = roster.membership_id
                JOIN uvse_finance_wallet wallet ON wallet.id = mandate.wallet_id
                JOIN uvse_finance_wallet_balance balance ON balance.wallet_id = wallet.id
                JOIN uvse_finance_account account ON account.id = wallet.ledger_account_id
                LEFT JOIN LATERAL (
                    SELECT policy.id, policy.effective_at, policy.kyc_required, policy.activation_fee_required
                    FROM uvse_finance_eligibility_policy policy
                    WHERE policy.branch_organization_id = notice.branch_id AND policy.state = 'published'
                      AND policy.effective_at <= checked_at
                    ORDER BY policy.effective_at DESC, policy.version DESC LIMIT 1
                ) eligibility ON true
                WHERE mandate.wallet_id = wallet_ref AND mandate.revoked_at IS NULL
                  AND mandate.authorized_at <= checked_at AND mandate.eligible_at <= checked_at
                  AND checked_at < mandate.expires_at AND notice.due_at < checked_at
                  AND mandate.eligible_at = visible.observed_at + interval '24 hours'
                  AND visible.observed_at >= notice.inbox_created_at
                  AND uvse_mgr_recovery_inbox_intact(notice.obligation_id)
                  AND uvse_finance_group_member_current(
                      notice.membership_id, notice.member_id, notice.group_id, checked_at
                  )
                  AND actual.program_id = notice.program_id AND actual.cycle_id = notice.cycle_id
                  AND actual.participation_id = notice.participation_id AND actual.round_id = notice.round_id
                  AND actual.branch_id = notice.branch_id AND actual.escrow_id = notice.escrow_id
                  AND actual.group_id = notice.group_id AND actual.member_id = notice.member_id
                  AND actual.membership_id = notice.membership_id AND actual.due_at = notice.due_at
                  AND actual.membership_version = mandate.membership_version
                  AND actual.assigned_minor = mandate.assigned_minor
                  AND actual.outstanding_minor = mandate.outstanding_minor
                  AND cycle.state = 'active' AND program.state = 'active' AND turn.state = 'collecting'
                  AND wallet.identity_id = notice.member_id AND wallet.organization_id IS NULL
                  AND wallet.purpose = 'personal' AND wallet.state = 'active' AND wallet.currency = 'KES'
                  AND account.state = 'active' AND account.currency = 'KES'
                  AND account.account_type = 'liability' AND account.normal_side = 'credit'
                  AND account.code = concat('wallet:identity:', wallet.identity_id, ':', 'personal')
                  AND balance.posted_minor > balance.held_minor
                  AND (
                      NOT require_policy OR EXISTS (
                          SELECT 1 FROM uvse_finance_debit_limit_policy policy WHERE policy.published_at <= checked_at
                      )
                  )
                  AND (
                      eligibility.id IS NULL
                      OR (
                          roster.approved_at < eligibility.effective_at
                          AND roster.created_at < eligibility.effective_at
                          AND EXISTS (
                              SELECT 1 FROM uvse_audit_record audit
                              WHERE audit.scope_id = notice.group_id AND audit.outcome = 'success'
                                AND audit.occurred_at = snapshot.created_at
                                AND (
                                    (snapshot.mgr_admitted_at < eligibility.effective_at
                                     AND snapshot.mgr_admission_audit_id = audit.id
                                     AND snapshot.mgr_admission_membership_id = notice.membership_id)
                                    OR CASE
                                        WHEN snapshot.mgr_admitted_at IS NULL
                                         AND current_setting('track_commit_timestamp') = 'on'
                                         AND snapshot.xmin = audit.xmin
                                         AND audit.xmin NOT IN ('0'::xid, '1'::xid, '2'::xid)
                                        THEN pg_xact_commit_timestamp(audit.xmin) < eligibility.effective_at
                                        ELSE false
                                    END
                                )
                                AND (
                                    (turn.round_number = 1 AND audit.actor_type = 'user'
                                     AND audit.actor_id = roster.approved_by
                                     AND audit.action = 'finance.contribution.merry_go_round_approved'
                                     AND audit.resource_type = 'finance_merry_go_round_round'
                                     AND audit.resource_id = turn.id)
                                    OR (audit.actor_type = 'system' AND audit.action = 'finance.contribution.cycle_prepared'
                                        AND audit.resource_type = 'finance_contribution_cycle'
                                        AND audit.resource_id = cycle.id)
                                )
                          )
                      )
                      OR (
                          (NOT eligibility.kyc_required OR EXISTS (
                              SELECT 1 FROM uvse_kyc_case kyc WHERE kyc.user_id = notice.member_id
                                AND kyc.state = 'verified' AND kyc.organization_id = notice.group_id
                          ))
                          AND (NOT eligibility.activation_fee_required OR EXISTS (
                              SELECT 1 FROM uvse_finance_activation_fee fee WHERE fee.membership_id = membership.id
                                AND fee.member_user_id = notice.member_id AND fee.cbo_organization_id = membership.cbo_id
                                AND fee.branch_organization_id = notice.branch_id AND fee.completed_at IS NOT NULL
                          ))
                      )
                  )
                  AND NOT EXISTS (SELECT 1 FROM {_ATTEMPT} attempted WHERE attempted.obligation_id = notice.obligation_id)
                  AND NOT EXISTS (
                      SELECT 1 FROM uvse_finance_merry_go_round_exit departure WHERE departure.recipient_id = roster.id
                  )
                  AND NOT EXISTS (
                      SELECT 1 FROM uvse_durable_job job WHERE job.job_type = 'finance.mgr.wallet_recovery'
                        AND job.subject_id = mandate.id AND job.status IN ('completed','dead_letter')
                  )
            )
        $$
    """)


def _install_activation_proof() -> None:
    op.execute("""
        CREATE FUNCTION uvse_mgr_turn_activation_verified(cycle_ref uuid, turn_ref uuid, checked_at timestamptz)
        RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT EXISTS (
                SELECT 1 FROM uvse_finance_merry_go_round_round turn
                JOIN uvse_finance_contribution_cycle cycle ON cycle.id = turn.cycle_id
                JOIN uvse_finance_contribution_program program ON program.id = turn.program_id
                    AND program.id = cycle.program_id
                JOIN uvse_audit_record audit ON audit.scope_id = program.scope_organization_id
                WHERE turn.id = turn_ref AND cycle.id = cycle_ref
                  AND audit.occurred_at <= checked_at AND audit.outcome = 'success'
                  AND (
                    (audit.action = 'finance.contribution.cycle_started' AND audit.actor_type = 'system'
                     AND audit.resource_type = 'finance_contribution_cycle' AND audit.resource_id = cycle.id
                     AND audit.details->>'state' = 'active')
                    OR
                    (audit.action = 'finance.contribution.merry_go_round_approved' AND audit.actor_type = 'user'
                     AND audit.resource_type = 'finance_merry_go_round_round' AND audit.resource_id = turn.id
                     AND audit.details->>'state' = 'collecting')
                  )
            )
        $$
    """)


def downgrade() -> None:
    op.execute(f"LOCK TABLE {_ATTEMPT} IN ACCESS EXCLUSIVE MODE")
    if op.get_bind().scalar(sa.text(f"SELECT EXISTS (SELECT 1 FROM {_ATTEMPT})")):
        raise RuntimeError("MGR recovery attempt history prevents downgrade")
    op.execute("DROP FUNCTION uvse_mgr_turn_activation_verified(uuid, uuid, timestamptz)")
    op.execute("DROP FUNCTION uvse_mgr_wallet_recovery_priority(uuid, timestamptz, boolean)")
    op.execute(
        "DROP TRIGGER uvse_mgr_recovery_mandate_not_consumed ON uvse_finance_mgr_recovery_mandate"
    )
    op.execute("DROP FUNCTION uvse_mgr_recovery_mandate_not_consumed()")
    op.execute(f"DROP TRIGGER {_REJECT} ON {_PAYOUT}")
    op.execute(f"DROP FUNCTION {_REJECT}()")
    op.execute(f"DROP TRIGGER {_HOLD} ON {_PAYOUT}")
    op.execute(f"DROP FUNCTION {_HOLD}()")
    op.drop_constraint(op.f(f"ck_{_PAYOUT}_destination_wallet_hold"), _PAYOUT, type_="check")
    op.drop_column(_PAYOUT, "recovery_hold_audit_id")
    op.create_check_constraint(
        "destination_wallet_hold",
        _PAYOUT,
        "destination_wallet_id IS NOT NULL OR state = 'held_for_review'",
    )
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
