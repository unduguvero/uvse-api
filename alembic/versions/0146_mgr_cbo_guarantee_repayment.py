"""Bind self-funded CBO guarantee repayments to the exact written installment and journal."""

from collections.abc import Sequence
from uuid import UUID

import sqlalchemy as sa

from alembic import op

revision: str = "0146_mgr_cbo_guarantee_repayment"
down_revision: str | None = "0145_mgr_cbo_guarantee_use"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_REPAYMENT = "uvse_finance_mgr_cbo_guarantee_repayment"
_INSTALLMENT = "uvse_finance_mgr_cbo_guarantee_installment"
_USE = "uvse_finance_mgr_cbo_guarantee_use"
_TERMS = "uvse_finance_mgr_cbo_guarantee_commitment"
_SOURCE = "finance.mgr.cbo_guarantee_repayment"
_ACTION = "finance.contribution.mgr.cbo_guarantee_repaid"
_RESOURCE = "mgr_cbo_guarantee_repayment"
_POLICY_LOCK = 438_170_113


def _ref(name: str, table: str, *, unique: bool = False, optional: bool = False) -> sa.Column[UUID]:
    return sa.Column(
        name,
        sa.Uuid(),
        sa.ForeignKey(f"{table}.id", ondelete="RESTRICT"),
        nullable=optional,
        unique=unique,
    )


def upgrade() -> None:
    op.create_table(
        _REPAYMENT,
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("commitment_id", sa.Uuid(), nullable=False),
        sa.Column("ordinal", sa.Integer(), nullable=False),
        sa.Column("due_date", sa.Date(), nullable=False),
        sa.Column("amount_minor", sa.BigInteger(), nullable=False),
        sa.Column("terms_sha256", sa.String(64), nullable=False),
        _ref("member_id", "uvse_identity"),
        _ref("session_id", "uvse_session"),
        sa.Column("session_generation", sa.BigInteger(), nullable=False),
        _ref("source_wallet_id", "uvse_finance_wallet"),
        _ref("source_ledger_id", "uvse_finance_account"),
        _ref("destination_wallet_id", "uvse_finance_wallet"),
        _ref("destination_ledger_id", "uvse_finance_account"),
        sa.Column("source_posted_before_minor", sa.BigInteger(), nullable=False),
        sa.Column("source_held_minor", sa.BigInteger(), nullable=False),
        sa.Column("destination_posted_before_minor", sa.BigInteger(), nullable=False),
        _ref("pin_audit_id", "uvse_audit_record", unique=True),
        _ref("audit_id", "uvse_audit_record", unique=True),
        _ref("journal_batch_id", "uvse_finance_journal_batch", unique=True),
        _ref("debit_limit_policy_id", "uvse_finance_debit_limit_policy", optional=True),
        sa.Column("posted_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["commitment_id", "ordinal"],
            [f"{_INSTALLMENT}.commitment_id", f"{_INSTALLMENT}.ordinal"],
            name="fk_mgr_cbo_guarantee_repayment_installment",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint(
            "commitment_id", "ordinal", name="uq_mgr_cbo_guarantee_repaid_installment"
        ),
        sa.CheckConstraint(
            "amount_minor > 0 AND ordinal > 0 AND session_generation > 0", name="positive"
        ),
        sa.CheckConstraint("terms_sha256 ~ '^[0-9a-f]{64}$'", name="terms_digest"),
        sa.CheckConstraint(
            "source_wallet_id <> destination_wallet_id AND source_ledger_id <> destination_ledger_id",
            name="distinct_custody",
        ),
        sa.CheckConstraint(
            "source_held_minor >= 0 AND source_posted_before_minor >= source_held_minor "
            "AND source_posted_before_minor - source_held_minor >= amount_minor "
            "AND destination_posted_before_minor >= 0",
            name="source_available",
        ),
    )
    _install_guards()


def _install_guards() -> None:
    op.execute(f"""
        CREATE FUNCTION uvse_mgr_cbo_guarantee_voided(commitment_ref uuid)
        RETURNS boolean LANGUAGE sql STABLE AS $$ SELECT false $$;

        -- Any retained repayment, including an anomalous posted journal whose
        -- receipt is unavailable, bars guarantee cancellation under the use lock.
        CREATE FUNCTION uvse_mgr_cbo_guarantee_has_repayment(commitment_ref uuid)
        RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT EXISTS (SELECT 1 FROM {_REPAYMENT} WHERE commitment_id = commitment_ref)
                OR EXISTS (
                    SELECT 1 FROM uvse_finance_journal_batch batch
                    JOIN uvse_audit_record audit ON audit.id = batch.audit_record_id
                    WHERE batch.source_type = '{_SOURCE}' AND batch.state = 'posted'
                      AND audit.action = '{_ACTION}' AND audit.resource_type = '{_RESOURCE}'
                      AND audit.resource_id = commitment_ref
                )
        $$;

        CREATE FUNCTION uvse_guard_mgr_cbo_guarantee_repayment() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE
            use_row {_USE}%ROWTYPE;
            checked_at timestamptz;
            current_policy uvse_finance_debit_limit_policy%ROWTYPE;
        BEGIN
            IF TG_OP <> 'INSERT' THEN
                RAISE EXCEPTION 'MGR CBO guarantee repayment evidence is immutable' USING ERRCODE = '23514';
            END IF;
            IF current_setting('transaction_isolation') NOT IN ('read committed','read uncommitted') THEN
                RAISE EXCEPTION 'MGR CBO guarantee repayment requires current financial evidence'
                    USING ERRCODE = '23514', CONSTRAINT = 'mgr_cbo_guarantee_repayment_debt';
            END IF;
            SELECT * INTO use_row FROM {_USE} WHERE commitment_id = NEW.commitment_id FOR UPDATE NOWAIT;
            IF use_row.state IS DISTINCT FROM 'posted'
               OR uvse_mgr_cbo_guarantee_voided(NEW.commitment_id) IS DISTINCT FROM false
               OR NOT uvse_mgr_cbo_guarantee_payment_proven(use_row.allocation_id)
               OR NOT EXISTS (
                    SELECT 1 FROM uvse_finance_contribution_payment_allocation allocation
                    JOIN uvse_finance_contribution_cycle cycle ON cycle.id = allocation.cycle_id
                    WHERE allocation.id = use_row.allocation_id
                      AND cycle.state NOT IN ('refund_pending', 'cancelled')
               )
            THEN
                RAISE EXCEPTION 'MGR CBO guarantee repayment requires an unvoided proven debt'
                    USING ERRCODE = '23514', CONSTRAINT = 'mgr_cbo_guarantee_repayment_debt';
            END IF;

            IF NOT pg_try_advisory_xact_lock(hashtextextended('finance:wallet-debit:' || NEW.source_wallet_id::text, 0))
               OR NOT pg_try_advisory_xact_lock_shared({_POLICY_LOCK})
            THEN
                RAISE EXCEPTION 'MGR CBO guarantee repayment debit admission is busy' USING ERRCODE = '55P03';
            END IF;
            PERFORM id FROM uvse_identity WHERE id = NEW.member_id FOR UPDATE NOWAIT;
            PERFORM id FROM uvse_finance_wallet
                WHERE id IN (NEW.source_wallet_id, NEW.destination_wallet_id) ORDER BY id FOR UPDATE NOWAIT;
            PERFORM id FROM uvse_finance_account
                WHERE id IN (NEW.source_ledger_id, NEW.destination_ledger_id) ORDER BY id FOR UPDATE NOWAIT;
            PERFORM wallet_id FROM uvse_finance_wallet_balance
                WHERE wallet_id IN (NEW.source_wallet_id, NEW.destination_wallet_id) ORDER BY wallet_id FOR UPDATE NOWAIT;
            SELECT * INTO current_policy FROM uvse_finance_debit_limit_policy
                WHERE published_at IS NOT NULL ORDER BY version DESC LIMIT 1;
            checked_at := clock_timestamp();

            IF NEW.posted_at > checked_at OR NEW.posted_at < greatest(use_row.posted_at, transaction_timestamp())
               OR NOT EXISTS (
                    SELECT 1 FROM {_TERMS} terms
                    JOIN {_INSTALLMENT} due ON due.commitment_id = terms.id AND due.ordinal = NEW.ordinal
                    WHERE terms.id = NEW.commitment_id AND terms.member_id = NEW.member_id
                      AND terms.terms_sha256 = NEW.terms_sha256 AND use_row.terms_sha256 = NEW.terms_sha256
                      AND due.due_date = NEW.due_date AND due.amount_minor = NEW.amount_minor
                      AND NOT EXISTS (
                          SELECT 1 FROM {_INSTALLMENT} prior
                          WHERE prior.commitment_id = terms.id AND prior.due_date < due.due_date
                            AND NOT EXISTS (SELECT 1 FROM {_REPAYMENT} paid
                                            WHERE paid.commitment_id = terms.id AND paid.ordinal = prior.ordinal)
                      )
               )
            THEN
                RAISE EXCEPTION 'MGR CBO guarantee repayment requires the exact next agreed installment'
                    USING ERRCODE = '23514', CONSTRAINT = 'mgr_cbo_guarantee_repayment_installment';
            END IF;

            IF NOT EXISTS (
                SELECT 1 FROM {_TERMS} terms
                JOIN uvse_finance_wallet payer ON payer.id = NEW.source_wallet_id
                JOIN uvse_finance_account payer_ledger ON payer_ledger.id = payer.ledger_account_id
                JOIN uvse_finance_wallet_balance payer_balance ON payer_balance.wallet_id = payer.id
                JOIN uvse_finance_wallet payee ON payee.id = NEW.destination_wallet_id
                JOIN uvse_finance_account payee_ledger ON payee_ledger.id = payee.ledger_account_id
                JOIN uvse_finance_wallet_balance payee_balance ON payee_balance.wallet_id = payee.id
                JOIN uvse_session login ON login.id = NEW.session_id AND login.user_id = NEW.member_id
                JOIN uvse_audit_record audit ON audit.id = NEW.audit_id
                JOIN uvse_audit_record pin ON pin.id = NEW.pin_audit_id
                JOIN uvse_finance_journal_batch batch ON batch.id = NEW.journal_batch_id
                WHERE terms.id = NEW.commitment_id
                  AND payer.identity_id = NEW.member_id AND payer.organization_id IS NULL
                  AND payer.purpose = 'personal' AND payer.state = 'active' AND payer.currency = 'KES'
                  AND payer_ledger.id = NEW.source_ledger_id
                  AND payer_ledger.code = concat('wallet:identity:', NEW.member_id, chr(58), 'personal')
                  AND payer_ledger.account_type = 'liability' AND payer_ledger.normal_side = 'credit'
                  AND payer_ledger.currency = 'KES' AND payer_ledger.state = 'active'
                  AND payee.id = terms.source_wallet_id AND payee.id = use_row.source_wallet_id
                  AND payee.organization_id = terms.cbo_id AND payee.organization_kind = 'cbo'
                  AND payee.identity_id IS NULL AND payee.purpose = 'general' AND payee.state = 'active'
                  AND payee.currency = 'KES' AND payee_ledger.id = NEW.destination_ledger_id
                  AND payee_ledger.id = terms.source_ledger_id AND payee_ledger.id = use_row.source_ledger_id
                  AND payee_ledger.code = concat('wallet:organization:', terms.cbo_id, chr(58), 'general')
                  AND payee_ledger.account_type = 'liability' AND payee_ledger.normal_side = 'credit'
                  AND payee_ledger.currency = 'KES' AND payee_ledger.state = 'active'
                  AND payer_balance.posted_minor = NEW.source_posted_before_minor - NEW.amount_minor
                  AND payer_balance.held_minor = NEW.source_held_minor
                  AND payer_balance.held_minor = (
                      SELECT coalesce(sum(hold.amount_minor), 0) FROM uvse_finance_hold hold
                      WHERE hold.wallet_id = payer.id AND hold.state = 'active'
                  )
                  AND payer_balance.posted_minor = (
                      SELECT coalesce(sum(CASE entry.direction WHEN 'credit' THEN entry.amount_minor
                                         ELSE -entry.amount_minor END), 0)
                      FROM uvse_finance_journal_entry entry WHERE entry.account_id = payer_ledger.id
                  )
                  AND payee_balance.posted_minor = NEW.destination_posted_before_minor::numeric + NEW.amount_minor
                  AND payee_balance.posted_minor = (
                      SELECT coalesce(sum(CASE entry.direction WHEN 'credit' THEN entry.amount_minor
                                         ELSE -entry.amount_minor END), 0)
                      FROM uvse_finance_journal_entry entry WHERE entry.account_id = payee_ledger.id
                  )
                  AND login.credential_generation = NEW.session_generation
                  AND uvse_mgr_cbo_guarantee_step_up(login.id, NEW.member_id, 'client', login.membership_id, checked_at)
                  AND pin.actor_type = 'user' AND pin.actor_id = NEW.member_id AND pin.outcome = 'success'
                  AND pin.action = 'wallet_pin.verified' AND pin.resource_type = 'wallet_pin'
                  AND pin.resource_id = NEW.member_id AND pin.request_id = audit.request_id
                  AND pin.occurred_at = transaction_timestamp() AND audit.occurred_at = transaction_timestamp()
                  AND audit.actor_type = 'user' AND audit.actor_id = NEW.member_id AND audit.outcome = 'success'
                  AND audit.action = '{_ACTION}' AND audit.resource_type = '{_RESOURCE}'
                  AND audit.resource_id = terms.id AND audit.scope_id = terms.cbo_id
                  AND audit.details = jsonb_strip_nulls(jsonb_build_object(
                      'count', NEW.ordinal, 'amount_minor', NEW.amount_minor, 'source_wallet_id', NEW.source_wallet_id,
                      'terms_sha256', concat('sha256:', NEW.terms_sha256), 'debit_limit_policy_id', NEW.debit_limit_policy_id))
                  AND NEW.debit_limit_policy_id IS NOT DISTINCT FROM current_policy.id
                  AND (current_policy.id IS NULL OR NEW.amount_minor <= current_policy.member_transaction_minor)
                  AND batch.state = 'posted' AND batch.source_type = '{_SOURCE}' AND batch.source_id = NEW.id
                  AND batch.audit_record_id = NEW.audit_id AND batch.posted_at = NEW.posted_at
                  AND uvse_mgr_savings_exact_journal(batch.id, NEW.source_ledger_id, NEW.destination_ledger_id, NEW.amount_minor)
            ) THEN
                RAISE EXCEPTION 'MGR CBO guarantee repayment requires exact owner, consent and wallet journal evidence'
                    USING ERRCODE = '23514', CONSTRAINT = 'mgr_cbo_guarantee_repayment_posting';
            END IF;
            RETURN NEW;
        END;
        $$;

        CREATE FUNCTION uvse_require_mgr_cbo_guarantee_repayment_receipt() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF NOT EXISTS (SELECT 1 FROM {_REPAYMENT} receipt
                           WHERE receipt.id = NEW.source_id AND receipt.journal_batch_id = NEW.id) THEN
                RAISE EXCEPTION 'MGR CBO guarantee repayment journal requires its exact immutable receipt'
                    USING ERRCODE = '23514';
            END IF;
            RETURN NULL;
        END;
        $$;

        CREATE TRIGGER uvse_mgr_cbo_guarantee_repayment_guard BEFORE INSERT OR UPDATE OR DELETE
        ON {_REPAYMENT} FOR EACH ROW EXECUTE FUNCTION uvse_guard_mgr_cbo_guarantee_repayment();
        CREATE TRIGGER uvse_mgr_cbo_guarantee_repayment_retained BEFORE TRUNCATE
        ON {_REPAYMENT} FOR EACH STATEMENT EXECUTE FUNCTION uvse_guard_mgr_cbo_guarantee_repayment();
        CREATE CONSTRAINT TRIGGER uvse_mgr_cbo_guarantee_repayment_journal_guard
        AFTER INSERT ON uvse_finance_journal_batch DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
        WHEN (NEW.source_type = '{_SOURCE}') EXECUTE FUNCTION uvse_require_mgr_cbo_guarantee_repayment_receipt();
    """)


def downgrade() -> None:
    op.execute(f"LOCK TABLE {_REPAYMENT} IN ACCESS EXCLUSIVE MODE")
    if op.get_bind().scalar(sa.text(f"SELECT EXISTS (SELECT 1 FROM {_REPAYMENT})")):
        raise RuntimeError("MGR CBO guarantee repayment history must be retained")
    op.execute(
        "DROP TRIGGER uvse_mgr_cbo_guarantee_repayment_journal_guard ON uvse_finance_journal_batch"
    )
    op.drop_table(_REPAYMENT)
    for function in (
        "uvse_require_mgr_cbo_guarantee_repayment_receipt()",
        "uvse_guard_mgr_cbo_guarantee_repayment()",
        "uvse_mgr_cbo_guarantee_has_repayment(uuid)",
        "uvse_mgr_cbo_guarantee_voided(uuid)",
    ):
        op.execute(f"DROP FUNCTION {function}")
