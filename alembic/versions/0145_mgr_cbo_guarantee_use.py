"""Post one independently authorized CBO guarantee and retain its exact unpaid schedule."""

from collections.abc import Sequence
from datetime import datetime
from uuid import UUID

import sqlalchemy as sa

from alembic import op

revision: str = "0145_mgr_cbo_guarantee_use"
down_revision: str | None = "0144_mgr_cbo_guarantee_terms"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_USE = "uvse_finance_mgr_cbo_guarantee_use"
_INSTALLMENT = "uvse_finance_mgr_cbo_guarantee_installment"
_COMMITMENT = "uvse_finance_mgr_cbo_guarantee_commitment"
_ASSENT = "uvse_finance_mgr_cbo_guarantee_assent"
_VOTE = "uvse_finance_mgr_cbo_guarantee_vote"
_ATTEMPT = "uvse_finance_mgr_recovery_attempt"
_NOTICE = "uvse_finance_mgr_recovery_notice"
_COMMAND = "uvse_finance_contribution_payment_command"
_ALLOCATION = "uvse_finance_contribution_payment_allocation"
_ESCROW = "uvse_finance_contribution_escrow"
_WALLET = "uvse_finance_wallet"
_BALANCE = "uvse_finance_wallet_balance"
_LEDGER = "uvse_finance_account"
_AUDIT = "uvse_audit_record"
_BATCH = "uvse_finance_journal_batch"
_ENTRY = "uvse_finance_journal_entry"
_LIMIT_POLICY = "uvse_finance_debit_limit_policy"
_BASIS = "overdue_cbo_guarantee"
_SOURCE = "finance.contribution.mgr.cbo_guarantee_payment"
_ACTION = "finance.contribution.mgr.cbo_guarantee_used"
_RESOURCE = "mgr_cbo_guarantee_use"
_POLICY_LOCK = 438_170_113

_WALLET_BASIS = "('owner_wallet','overdue_wallet_recovery')"
_SAVINGS_CHECK = (
    "(funding_basis = 'overdue_savings_recovery' AND "
    "source_wallet_id IS NULL AND source_savings_account_id IS NOT NULL)"
)


def _ref(
    name: str,
    table: str,
    *,
    key: str = "id",
    nullable: bool = False,
    primary: bool = False,
    unique: bool = False,
) -> sa.Column[UUID]:
    return sa.Column(
        name,
        sa.Uuid(),
        sa.ForeignKey(f"{table}.{key}", ondelete="RESTRICT"),
        nullable=nullable,
        primary_key=primary,
        unique=unique,
    )


def _time(name: str, *, nullable: bool = False) -> sa.Column[datetime]:
    return sa.Column(name, sa.DateTime(timezone=True), nullable=nullable)


def _funding_check(wallet_basis: str) -> None:
    op.drop_constraint("funding_basis", _COMMAND, type_="check")
    op.create_check_constraint(
        "funding_basis",
        _COMMAND,
        f"(funding_basis IN {wallet_basis} AND source_wallet_id IS NOT NULL "
        f"AND source_savings_account_id IS NULL) OR {_SAVINGS_CHECK}",
    )


def upgrade() -> None:
    _funding_check(f"('owner_wallet','overdue_wallet_recovery','{_BASIS}')")
    op.create_table(
        _USE,
        _ref("commitment_id", _COMMITMENT, primary=True),
        _ref("obligation_id", _ATTEMPT, key="obligation_id", unique=True),
        _ref("admin_id", "uvse_identity"),
        _ref("assignment_id", "uvse_admin_assignment"),
        _ref("session_id", "uvse_session"),
        _ref("source_wallet_id", _WALLET),
        _ref("source_ledger_id", _LEDGER),
        _ref("escrow_id", _ESCROW),
        _ref("escrow_ledger_id", _LEDGER),
        _ref("assent_audit_id", _AUDIT, unique=True),
        _ref("audit_id", _AUDIT, unique=True),
        _ref("debit_limit_policy_id", _LIMIT_POLICY, nullable=True),
        sa.Column("terms_sha256", sa.String(64), nullable=False),
        sa.Column("principal_minor", sa.BigInteger(), nullable=False),
        sa.Column("source_posted_before_minor", sa.BigInteger(), nullable=False),
        sa.Column("source_held_minor", sa.BigInteger(), nullable=False),
        _time("admitted_at"),
        sa.Column("state", sa.String(12), nullable=False),
        _ref("payment_command_id", _COMMAND, nullable=True, unique=True),
        _ref("allocation_id", _ALLOCATION, nullable=True, unique=True),
        _ref("journal_batch_id", _BATCH, nullable=True, unique=True),
        _time("posted_at", nullable=True),
        sa.CheckConstraint("principal_minor > 0", name="principal"),
        sa.CheckConstraint("terms_sha256 ~ '^[0-9a-f]{64}$'", name="digest"),
        sa.CheckConstraint(
            "source_posted_before_minor >= principal_minor AND source_held_minor >= 0 "
            "AND source_posted_before_minor - source_held_minor >= principal_minor",
            name="pre_posting_funds",
        ),
        sa.CheckConstraint("source_ledger_id <> escrow_ledger_id", name="custody"),
        sa.CheckConstraint(
            "(state = 'pending' AND posted_at IS NULL AND payment_command_id IS NULL "
            "AND allocation_id IS NULL AND journal_batch_id IS NULL) OR "
            "(state = 'posted' AND posted_at IS NOT NULL AND posted_at = admitted_at "
            "AND payment_command_id IS NOT NULL AND allocation_id IS NOT NULL AND journal_batch_id IS NOT NULL)",
            name="posting_state",
        ),
    )
    op.create_index(
        "ix_mgr_cbo_guarantee_wallet_usage", _USE, ["source_wallet_id", "state", "posted_at"]
    )
    op.create_table(
        _INSTALLMENT,
        _ref("commitment_id", _USE, key="commitment_id", primary=True),
        sa.Column("ordinal", sa.Integer(), primary_key=True),
        sa.Column("due_date", sa.Date(), nullable=False),
        sa.Column("amount_minor", sa.BigInteger(), nullable=False),
        sa.CheckConstraint("ordinal BETWEEN 1 AND 120", name="ordinal"),
        sa.CheckConstraint("amount_minor > 0", name="amount"),
        sa.UniqueConstraint(
            "commitment_id", "due_date", name="uq_mgr_cbo_guarantee_installment_due"
        ),
    )
    _install_payment_evidence()
    _install_approval_guards()
    _install_cutover_guards()


def _install_payment_evidence() -> None:
    op.execute(f"""
        CREATE OR REPLACE FUNCTION uvse_mgr_cbo_guarantee_has_use(commitment_ref uuid)
        RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT EXISTS (SELECT 1 FROM {_USE} payment WHERE payment.commitment_id = commitment_ref
                AND payment.state = 'posted')
        $$;

        CREATE FUNCTION uvse_mgr_cbo_guarantee_use_actor(
            commitment_ref uuid, admin_ref uuid, assignment_ref uuid, login_ref uuid, at_time timestamptz
        ) RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT EXISTS (
                SELECT 1 FROM {_COMMITMENT} agreement WHERE agreement.id = commitment_ref
                  AND uvse_mgr_cbo_guarantee_admin(agreement.cbo_id, admin_ref, assignment_ref, at_time)
                  AND uvse_mgr_cbo_guarantee_step_up(login_ref, admin_ref, 'admin', assignment_ref, at_time)
                  AND NOT uvse_finance_group_same_person(admin_ref, agreement.member_id)
                  AND NOT uvse_finance_group_same_person(admin_ref, agreement.proposer_id)
                  AND NOT EXISTS (
                    SELECT 1 FROM {_VOTE} vote WHERE vote.commitment_id = agreement.id
                      AND uvse_finance_group_same_person(admin_ref, vote.voter_id)
                  )
            )
        $$;

        -- This historical proof remains valid after authorization expiry or a later refund.
        CREATE FUNCTION uvse_mgr_cbo_guarantee_payment_proven(allocation_ref uuid)
        RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT EXISTS (
                SELECT 1 FROM {_USE} payment
                JOIN {_COMMITMENT} terms ON terms.id = payment.commitment_id
                JOIN {_ATTEMPT} attempt ON attempt.obligation_id = payment.obligation_id
                JOIN {_NOTICE} notice ON notice.obligation_id = attempt.obligation_id
                JOIN {_ASSENT} assent ON assent.commitment_id = terms.id
                JOIN {_ALLOCATION} allocation ON allocation.id = payment.allocation_id
                JOIN {_COMMAND} command ON command.id = payment.payment_command_id
                JOIN {_BATCH} batch ON batch.id = payment.journal_batch_id
                JOIN {_AUDIT} payment_audit ON payment_audit.id = command.audit_record_id
                JOIN {_AUDIT} approval_audit ON approval_audit.id = payment.audit_id
                WHERE payment.allocation_id = allocation_ref AND payment.state = 'posted'
                  AND payment.obligation_id = terms.obligation_id AND payment.terms_sha256 = terms.terms_sha256
                  AND assent.audit_id = payment.assent_audit_id AND assent.decision = 'accepted'
                  AND assent.member_id = terms.member_id AND assent.terms_sha256 = terms.terms_sha256
                  AND assent.decided_at <= payment.admitted_at
                  AND NOT EXISTS (SELECT 1 FROM {_VOTE} vote WHERE vote.commitment_id = terms.id
                      AND (vote.decision <> 'approved' OR vote.terms_sha256 <> terms.terms_sha256
                           OR vote.voted_at > assent.decided_at))
                  AND (SELECT count(*) FROM {_VOTE} WHERE commitment_id = terms.id) = 3
                  AND payment.source_wallet_id = terms.source_wallet_id AND payment.source_ledger_id = terms.source_ledger_id
                  AND payment.escrow_id = notice.escrow_id AND payment.principal_minor = terms.principal_minor
                  AND notice.member_id = terms.member_id AND notice.participation_id = command.participation_id
                  AND attempt.member_id = terms.member_id AND attempt.program_id = allocation.program_id
                  AND attempt.cycle_id = command.cycle_id AND command.cycle_id = allocation.cycle_id
                  AND command.participation_id = allocation.participation_id
                  AND command.payer_identity_id = terms.member_id AND allocation.payer_identity_id = terms.member_id
                  AND command.source_wallet_id = payment.source_wallet_id AND allocation.source_wallet_id = payment.source_wallet_id
                  AND command.source_savings_account_id IS NULL AND allocation.source_savings_account_id IS NULL
                  AND allocation.escrow_account_id = payment.escrow_id AND allocation.payment_command_id = command.id
                  AND command.funding_basis = '{_BASIS}' AND command.idempotency_key = terms.id
                  AND command.state = 'posted' AND command.currency = 'KES' AND allocation.currency = 'KES'
                  AND command.amount_minor = payment.principal_minor AND allocation.amount_minor = payment.principal_minor
                  AND command.journal_batch_id = batch.id AND allocation.journal_batch_id = batch.id
                  AND batch.source_type = '{_SOURCE}' AND batch.source_id = command.id AND batch.state = 'posted'
                  AND batch.audit_record_id = command.audit_record_id AND batch.posted_at = payment.posted_at
                  AND payment_audit.action = 'finance.contribution.payment_posted'
                  AND payment_audit.actor_type = 'system' AND payment_audit.outcome = 'success'
                  AND payment_audit.resource_type = 'contribution_cycle' AND payment_audit.resource_id = attempt.cycle_id
                  AND payment_audit.scope_id = terms.group_id AND payment_audit.details->>'purpose' = 'merry_go_round_cbo_guarantee'
                  AND payment_audit.details->>'debit_limit_policy_id' IS NOT DISTINCT FROM payment.debit_limit_policy_id::text
                  AND approval_audit.action = '{_ACTION}' AND approval_audit.resource_type = '{_RESOURCE}'
                  AND approval_audit.resource_id = payment.commitment_id AND approval_audit.scope_id = terms.cbo_id
                  AND approval_audit.actor_type = 'user' AND approval_audit.actor_id = payment.admin_id
                  AND approval_audit.outcome = 'success' AND approval_audit.request_id = payment_audit.request_id
                  AND approval_audit.details->>'assignment_id' = payment.assignment_id::text
                  AND approval_audit.details->>'terms_sha256' = 'sha256:' || payment.terms_sha256
                  AND approval_audit.details->'amount_minor' = to_jsonb(payment.principal_minor)
                  AND approval_audit.details->>'debit_limit_policy_id' IS NOT DISTINCT FROM payment.debit_limit_policy_id::text
                  AND uvse_mgr_savings_exact_journal(batch.id, payment.source_ledger_id, payment.escrow_ledger_id, payment.principal_minor)
                  AND terms.installments = (SELECT jsonb_agg(
                      jsonb_build_object('amount_minor', amount_minor, 'due_date', to_char(due_date, 'YYYY-MM-DD'))
                      ORDER BY ordinal)
                      FROM {_INSTALLMENT} WHERE commitment_id = payment.commitment_id)
            )
        $$;
    """)


def _install_approval_guards() -> None:
    op.execute(f"""
        CREATE FUNCTION uvse_guard_mgr_cbo_guarantee_use() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE
            approved record;
            current_policy {_LIMIT_POLICY}%ROWTYPE;
            checked_at timestamptz;
        BEGIN
            IF TG_OP = 'DELETE' OR TG_OP = 'TRUNCATE' THEN
                RAISE EXCEPTION 'CBO guarantee use retains its approved obligation' USING ERRCODE = '23514';
            END IF;
            IF current_setting('transaction_isolation') NOT IN ('read committed','read uncommitted') THEN
                RAISE EXCEPTION 'CBO guarantee requires current financial evidence' USING ERRCODE = '23514';
            END IF;
            IF TG_OP = 'INSERT' THEN
                IF NEW.state <> 'pending' OR NOT pg_try_advisory_xact_lock_shared({_POLICY_LOCK}) THEN
                    RAISE EXCEPTION 'CBO guarantee requires serialized pre-posting approval' USING ERRCODE = '23514';
                END IF;
                IF NOT pg_try_advisory_xact_lock(hashtextextended('finance:wallet-debit:' || NEW.source_wallet_id::text, 0)) THEN
                    RAISE EXCEPTION 'CBO guarantee source admission is busy' USING ERRCODE = '55P03';
                END IF;
                PERFORM uvse_mgr_cbo_guarantee_lock_stage(NEW.obligation_id, NEW.admin_id);
                PERFORM id FROM {_LEDGER} WHERE id IN (NEW.source_ledger_id, NEW.escrow_ledger_id) ORDER BY id FOR UPDATE NOWAIT;
                PERFORM id FROM {_WALLET} WHERE id = NEW.source_wallet_id FOR UPDATE NOWAIT;
                PERFORM wallet_id FROM {_BALANCE} WHERE wallet_id = NEW.source_wallet_id FOR UPDATE NOWAIT;
                SELECT * INTO approved FROM uvse_mgr_cbo_guarantee_ready(NEW.commitment_id);
                SELECT * INTO current_policy FROM {_LIMIT_POLICY} WHERE published_at IS NOT NULL ORDER BY version DESC LIMIT 1;
                checked_at := clock_timestamp();
                IF approved.commitment_id IS NULL
                    OR (NEW.obligation_id, NEW.source_wallet_id, NEW.source_ledger_id, NEW.escrow_id, NEW.assent_audit_id,
                        NEW.terms_sha256, NEW.principal_minor) IS DISTINCT FROM
                       (approved.obligation_id, approved.source_wallet_id, approved.source_ledger_id, approved.escrow_id,
                        approved.assent_audit_id, approved.terms_sha256::varchar, approved.principal_minor)
                    OR NEW.admitted_at NOT BETWEEN transaction_timestamp() AND checked_at
                    OR NEW.debit_limit_policy_id IS DISTINCT FROM current_policy.id
                    OR (current_policy.id IS NOT NULL AND NEW.principal_minor > current_policy.organization_transaction_minor)
                    OR NOT uvse_mgr_cbo_guarantee_use_actor(NEW.commitment_id, NEW.admin_id, NEW.assignment_id, NEW.session_id, checked_at)
                    OR NOT EXISTS (
                        SELECT 1 FROM {_ESCROW} escrow JOIN {_LEDGER} ledger ON ledger.id = escrow.ledger_account_id
                        JOIN uvse_finance_merry_go_round_round turn ON turn.cycle_id = approved.cycle_id
                        WHERE escrow.id = NEW.escrow_id AND ledger.id = NEW.escrow_ledger_id
                          AND escrow.branch_organization_id = approved.branch_id AND escrow.state = 'active'
                          AND escrow.goal_program_id IS NULL AND escrow.currency = 'KES'
                          AND ledger.account_type = 'liability' AND ledger.normal_side = 'credit'
                          AND ledger.currency = 'KES' AND ledger.state = 'active'
                          AND ledger.code = 'finance:contribution:escrow:branch:' || approved.branch_id::text
                          AND turn.program_id = approved.program_id AND turn.state = 'collecting'
                    )
                    OR NOT EXISTS (
                        SELECT 1 FROM {_BALANCE} balance WHERE balance.wallet_id = NEW.source_wallet_id
                          AND balance.posted_minor = NEW.source_posted_before_minor AND balance.held_minor = NEW.source_held_minor
                          AND balance.posted_minor - balance.held_minor >= NEW.principal_minor
                          AND balance.held_minor = (SELECT coalesce(sum(hold.amount_minor), 0)
                              FROM uvse_finance_hold hold WHERE hold.wallet_id = balance.wallet_id AND hold.state = 'active')
                          AND balance.posted_minor = (SELECT coalesce(sum(
                              CASE line.direction WHEN 'credit' THEN line.amount_minor ELSE -line.amount_minor END), 0)
                              FROM {_ENTRY} line WHERE line.account_id = NEW.source_ledger_id)
                    )
                    OR NOT EXISTS (
                        SELECT 1 FROM {_AUDIT} audit WHERE audit.id = NEW.audit_id AND audit.occurred_at = transaction_timestamp()
                          AND audit.action = '{_ACTION}' AND audit.resource_type = '{_RESOURCE}'
                          AND audit.resource_id = NEW.commitment_id AND audit.scope_id = approved.cbo_id
                          AND audit.actor_type = 'user' AND audit.actor_id = NEW.admin_id AND audit.outcome = 'success'
                          AND audit.details->>'assignment_id' = NEW.assignment_id::text
                          AND audit.details->>'terms_sha256' = 'sha256:' || NEW.terms_sha256
                          AND audit.details->'amount_minor' = to_jsonb(NEW.principal_minor)
                          AND audit.details->>'debit_limit_policy_id' IS NOT DISTINCT FROM NEW.debit_limit_policy_id::text
                    )
                THEN
                    RAISE EXCEPTION 'CBO guarantee requires an exact live approved commitment and unencumbered general wallet'
                        USING ERRCODE = '23514';
                END IF;
            ELSE
                IF OLD.state <> 'pending' OR NEW.state <> 'posted'
                    OR (to_jsonb(OLD) - ARRAY['state','posted_at','payment_command_id','allocation_id','journal_batch_id'])
                       IS DISTINCT FROM
                       (to_jsonb(NEW) - ARRAY['state','posted_at','payment_command_id','allocation_id','journal_batch_id'])
                THEN
                    RAISE EXCEPTION 'CBO guarantee terms and expenditure are immutable' USING ERRCODE = '23514';
                END IF;
                SELECT * INTO approved FROM uvse_mgr_cbo_guarantee_authorized(NEW.commitment_id);
                IF approved.commitment_id IS NULL OR NEW.assent_audit_id IS DISTINCT FROM approved.assent_audit_id
                    OR NOT uvse_mgr_cbo_guarantee_use_actor(
                        NEW.commitment_id, NEW.admin_id, NEW.assignment_id, NEW.session_id, clock_timestamp()
                    )
                    OR NOT EXISTS (
                        SELECT 1 FROM {_BALANCE} balance WHERE balance.wallet_id = NEW.source_wallet_id
                          AND balance.posted_minor = NEW.source_posted_before_minor - NEW.principal_minor
                          AND balance.held_minor = NEW.source_held_minor
                    )
                THEN
                    RAISE EXCEPTION 'CBO guarantee requires current approval and exact wallet debit' USING ERRCODE = '23514';
                END IF;
            END IF;
            RETURN NEW;
        END;
        $$;

        CREATE FUNCTION uvse_guard_mgr_cbo_guarantee_installment() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP <> 'INSERT' THEN
                RAISE EXCEPTION 'CBO guarantee written installments are immutable' USING ERRCODE = '23514';
            END IF;
            IF NOT EXISTS (
                SELECT 1 FROM {_USE} payment JOIN {_COMMITMENT} terms ON terms.id = payment.commitment_id
                JOIN {_AUDIT} audit ON audit.id = payment.audit_id
                WHERE payment.commitment_id = NEW.commitment_id AND payment.state = 'posted'
                  AND audit.occurred_at = transaction_timestamp()
                  AND (terms.installments -> (NEW.ordinal - 1)) =
                      jsonb_build_object('amount_minor', NEW.amount_minor, 'due_date', to_char(NEW.due_date, 'YYYY-MM-DD'))
            ) THEN
                RAISE EXCEPTION 'CBO guarantee installment requires the exact original unpaid schedule'
                    USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;

        CREATE TRIGGER mgr_cbo_guarantee_use_guard BEFORE INSERT OR UPDATE OR DELETE ON {_USE}
            FOR EACH ROW EXECUTE FUNCTION uvse_guard_mgr_cbo_guarantee_use();
        CREATE TRIGGER mgr_cbo_guarantee_use_retain BEFORE TRUNCATE ON {_USE}
            FOR EACH STATEMENT EXECUTE FUNCTION uvse_guard_mgr_cbo_guarantee_use();
        CREATE TRIGGER mgr_cbo_guarantee_installment_guard BEFORE INSERT OR UPDATE OR DELETE ON {_INSTALLMENT}
            FOR EACH ROW EXECUTE FUNCTION uvse_guard_mgr_cbo_guarantee_installment();
        CREATE TRIGGER mgr_cbo_guarantee_installment_retain BEFORE TRUNCATE ON {_INSTALLMENT}
            FOR EACH STATEMENT EXECUTE FUNCTION uvse_guard_mgr_cbo_guarantee_installment();
    """)


def _install_cutover_guards() -> None:
    op.execute(f"""
        CREATE FUNCTION uvse_require_mgr_cbo_guarantee_batch(batch_ref uuid) RETURNS void LANGUAGE plpgsql AS $$
        BEGIN
            IF NOT EXISTS (
                SELECT 1 FROM {_USE} payment WHERE payment.journal_batch_id = batch_ref
                    AND uvse_mgr_cbo_guarantee_payment_proven(payment.allocation_id)
            ) THEN
                RAISE EXCEPTION 'CBO guarantee requires an exact posted use and unpaid schedule' USING ERRCODE = '23514';
            END IF;
        END;
        $$;

        CREATE FUNCTION uvse_guard_mgr_cbo_guarantee_posting_links() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE
            payment_batch uuid;
        BEGIN
            CASE TG_TABLE_NAME
                WHEN '{_USE}' THEN
                    SELECT journal_batch_id INTO payment_batch FROM {_USE} WHERE commitment_id = NEW.commitment_id;
                WHEN '{_COMMAND}' THEN
                    IF (NEW.funding_basis = '{_BASIS}') <> EXISTS (
                        SELECT 1 FROM {_AUDIT} audit WHERE audit.id = NEW.audit_record_id
                          AND audit.details->>'purpose' = 'merry_go_round_cbo_guarantee'
                    ) THEN
                        RAISE EXCEPTION 'CBO guarantee basis requires its reserved payment audit purpose'
                            USING ERRCODE = '23514';
                    END IF;
                    IF NEW.funding_basis <> '{_BASIS}' THEN RETURN NULL; END IF;
                    SELECT journal_batch_id INTO payment_batch FROM {_COMMAND} WHERE id = NEW.id;
                WHEN '{_ALLOCATION}' THEN
                    IF NOT EXISTS (SELECT 1 FROM {_COMMAND} command WHERE command.id = NEW.payment_command_id
                        AND command.funding_basis = '{_BASIS}') THEN RETURN NULL; END IF;
                    IF NOT uvse_mgr_cbo_guarantee_payment_proven(NEW.id) THEN
                        RAISE EXCEPTION 'CBO guarantee allocation requires its exact use' USING ERRCODE = '23514';
                    END IF;
                    RETURN NULL;
                WHEN '{_BATCH}' THEN
                    payment_batch := NEW.id;
                WHEN '{_ENTRY}' THEN
                    IF NOT EXISTS (SELECT 1 FROM {_BATCH} batch WHERE batch.id = NEW.journal_batch_id
                        AND batch.source_type = '{_SOURCE}') THEN RETURN NULL; END IF;
                    payment_batch := NEW.journal_batch_id;
            END CASE;
            PERFORM uvse_require_mgr_cbo_guarantee_batch(payment_batch);
            RETURN NULL;
        END;
        $$;

        CREATE CONSTRAINT TRIGGER mgr_cbo_guarantee_use_proof AFTER INSERT OR UPDATE ON {_USE}
            DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION uvse_guard_mgr_cbo_guarantee_posting_links();
        CREATE CONSTRAINT TRIGGER mgr_cbo_guarantee_command_proof AFTER INSERT OR UPDATE ON {_COMMAND}
            DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
            EXECUTE FUNCTION uvse_guard_mgr_cbo_guarantee_posting_links();
        CREATE CONSTRAINT TRIGGER mgr_cbo_guarantee_allocation_proof AFTER INSERT OR UPDATE ON {_ALLOCATION}
            DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION uvse_guard_mgr_cbo_guarantee_posting_links();
        CREATE CONSTRAINT TRIGGER mgr_cbo_guarantee_batch_proof AFTER INSERT ON {_BATCH}
            DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.source_type = '{_SOURCE}')
            EXECUTE FUNCTION uvse_guard_mgr_cbo_guarantee_posting_links();
        CREATE CONSTRAINT TRIGGER mgr_cbo_guarantee_entry_proof AFTER INSERT ON {_ENTRY}
            DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION uvse_guard_mgr_cbo_guarantee_posting_links();
    """)


def downgrade() -> None:
    op.execute(f"LOCK TABLE {_USE}, {_INSTALLMENT} IN ACCESS EXCLUSIVE MODE")
    if op.get_bind().scalar(sa.text(f"SELECT EXISTS (SELECT 1 FROM {_USE})")):
        raise RuntimeError(
            "Posted CBO guarantee evidence and its written schedule require retention"
        )
    for table, trigger in (
        (_ENTRY, "entry_proof"),
        (_BATCH, "batch_proof"),
        (_ALLOCATION, "allocation_proof"),
        (_COMMAND, "command_proof"),
        (_INSTALLMENT, "installment_guard"),
        (_INSTALLMENT, "installment_retain"),
        (_USE, "use_guard"),
        (_USE, "use_retain"),
        (_USE, "use_proof"),
    ):
        op.execute(f"DROP TRIGGER mgr_cbo_guarantee_{trigger} ON {table}")
    for signature in (
        "uvse_guard_mgr_cbo_guarantee_posting_links()",
        "uvse_require_mgr_cbo_guarantee_batch(uuid)",
        "uvse_guard_mgr_cbo_guarantee_installment()",
        "uvse_guard_mgr_cbo_guarantee_use()",
        "uvse_mgr_cbo_guarantee_payment_proven(uuid)",
        "uvse_mgr_cbo_guarantee_use_actor(uuid, uuid, uuid, uuid, timestamptz)",
    ):
        op.execute(f"DROP FUNCTION {signature}")
    op.execute("""
        CREATE OR REPLACE FUNCTION uvse_mgr_cbo_guarantee_has_use(commitment_ref uuid)
        RETURNS boolean LANGUAGE sql STABLE AS $$ SELECT false $$;
    """)
    _funding_check(_WALLET_BASIS)
    op.drop_table(_INSTALLMENT)
    op.drop_table(_USE)
