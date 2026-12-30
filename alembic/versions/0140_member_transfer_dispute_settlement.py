"""Require a consented, independent decision for any member transfer compensation."""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0140_member_transfer_settlement"
down_revision: str | None = "0139_member_transfer_review"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_SETTLEMENT = "uvse_finance_transfer_dispute_settlement"
_BATCH = "uvse_finance_journal_batch"
_ENTRY = "uvse_finance_journal_entry"
_AUDIT = "uvse_audit_record"
_SOURCE = "finance.transfer.dispute_compensated"


def upgrade() -> None:
    op.create_table(
        _SETTLEMENT,
        sa.Column(
            "dispute_id",
            sa.Uuid(),
            sa.ForeignKey("uvse_finance_transfer_dispute.id", ondelete="RESTRICT"),
            primary_key=True,
        ),
        sa.Column(
            "review_audit_id",
            sa.Uuid(),
            sa.ForeignKey(f"{_AUDIT}.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column(
            "consent_audit_id",
            sa.Uuid(),
            sa.ForeignKey(f"{_AUDIT}.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column(
            "scope_id",
            sa.Uuid(),
            sa.ForeignKey("uvse_organization.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("scope_kind", sa.String(16), nullable=False),
        sa.Column(
            "reviewer_id",
            sa.Uuid(),
            sa.ForeignKey("uvse_identity.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column(
            "reviewer_assignment_id",
            sa.Uuid(),
            sa.ForeignKey("uvse_admin_assignment.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("terms_sha256", sa.String(64), nullable=False),
        sa.Column("amount_minor", sa.BigInteger(), nullable=False),
        sa.Column(
            "journal_batch_id",
            sa.Uuid(),
            sa.ForeignKey(f"{_BATCH}.id", ondelete="RESTRICT"),
            nullable=False,
            unique=True,
        ),
        sa.Column(
            "debit_limit_policy_id",
            sa.Uuid(),
            sa.ForeignKey("uvse_finance_debit_limit_policy.id", ondelete="RESTRICT"),
        ),
        sa.Column(
            "audit_id",
            sa.Uuid(),
            sa.ForeignKey(f"{_AUDIT}.id", ondelete="RESTRICT"),
            nullable=False,
            unique=True,
        ),
        sa.Column("posted_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("amount_minor > 0", name="amount"),
        sa.CheckConstraint("terms_sha256 ~ '^[0-9a-f]{64}$'", name="terms"),
        sa.CheckConstraint("scope_kind IN ('branch','foundation')", name="scope_kind"),
    )
    op.execute(f"""
        CREATE OR REPLACE FUNCTION uvse_finance_transfer_dispute_has_settlement(dispute_ref uuid)
        RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT EXISTS (SELECT 1 FROM {_SETTLEMENT} WHERE dispute_id = dispute_ref);
        $$;

        CREATE FUNCTION uvse_guard_transfer_dispute_settlement() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP <> 'INSERT' THEN
                RAISE EXCEPTION 'Transfer dispute settlement is immutable' USING ERRCODE = '23514';
            END IF;
            IF current_setting('transaction_isolation') NOT IN ('read committed', 'read uncommitted') THEN
                RAISE EXCEPTION 'Transfer dispute requires currently committed authority' USING ERRCODE = '23514';
            END IF;
            PERFORM 1 FROM uvse_finance_transfer_dispute WHERE id = NEW.dispute_id FOR NO KEY UPDATE;
            RETURN NEW;
        END;
        $$;

        CREATE FUNCTION uvse_require_transfer_dispute_journal(batch_ref uuid) RETURNS void LANGUAGE plpgsql AS $$
        DECLARE
            batch {_BATCH}%ROWTYPE;
            settlement {_SETTLEMENT}%ROWTYPE;
            proof record;
            debit_account uuid;
            credit_account uuid;
            active_policy uvse_finance_debit_limit_policy%ROWTYPE;
        BEGIN
            SELECT * INTO STRICT batch FROM {_BATCH} WHERE id = batch_ref;
            SELECT * INTO settlement FROM {_SETTLEMENT} WHERE journal_batch_id = batch_ref;
            IF NOT FOUND OR batch.source_type <> '{_SOURCE}' OR batch.source_id <> settlement.dispute_id
                OR batch.audit_record_id <> settlement.audit_id OR batch.posted_at <> settlement.posted_at
            THEN
                RAISE EXCEPTION 'Transfer dispute journal requires its settlement receipt' USING ERRCODE = '23514';
            END IF;
            PERFORM 1 FROM uvse_finance_transfer_dispute WHERE id = settlement.dispute_id FOR NO KEY UPDATE;
            SELECT * INTO proof FROM uvse_finance_transfer_dispute_authorized(settlement.dispute_id);
            IF NOT FOUND OR proof.amount_minor <> settlement.amount_minor
                OR proof.terms_sha256 <> settlement.terms_sha256
                OR proof.review_audit_id <> settlement.review_audit_id
                OR proof.consent_audit_id <> settlement.consent_audit_id
                OR proof.scope_id <> settlement.scope_id OR proof.scope_kind <> settlement.scope_kind
                OR proof.reviewer_id <> settlement.reviewer_id OR proof.reviewer_assignment_id <> settlement.reviewer_assignment_id
                OR settlement.posted_at < proof.authorized_at
                OR settlement.posted_at >= proof.expires_at OR settlement.posted_at > clock_timestamp()
                OR NOT EXISTS (
                    SELECT 1 FROM {_AUDIT} audit WHERE audit.id = settlement.audit_id
                      AND audit.action = '{_SOURCE}' AND audit.actor_type = 'user'
                      AND audit.actor_id = proof.reviewer_id AND audit.outcome = 'success'
                      AND audit.resource_type = 'finance_transfer_dispute' AND audit.resource_id = settlement.dispute_id
                      AND audit.scope_id = proof.scope_id
                      AND audit.details ->> 'terms_sha256' = 'sha256:' || settlement.terms_sha256
                      AND audit.details ->> 'assignment_id' = proof.reviewer_assignment_id::text
                      AND audit.details -> 'amount_minor' = to_jsonb(settlement.amount_minor)
                )
            THEN
                RAISE EXCEPTION 'Transfer dispute requires unexpired reviewed and authorized terms' USING ERRCODE = '23514';
            END IF;
            PERFORM pg_advisory_xact_lock_shared(438170113);
            SELECT * INTO active_policy FROM uvse_finance_debit_limit_policy
                WHERE published_at IS NOT NULL ORDER BY version DESC LIMIT 1;
            IF settlement.debit_limit_policy_id IS DISTINCT FROM active_policy.id
                OR (active_policy.id IS NOT NULL AND settlement.amount_minor > active_policy.member_transaction_minor)
                OR NOT EXISTS (
                    SELECT 1 FROM {_AUDIT} audit WHERE audit.id = settlement.audit_id
                    AND audit.details ->> 'debit_limit_policy_id' IS NOT DISTINCT FROM active_policy.id::text
                )
            THEN
                RAISE EXCEPTION 'Transfer dispute requires the current member debit policy' USING ERRCODE = '23514';
            END IF;
            SELECT ledger_account_id INTO debit_account FROM uvse_finance_wallet
                WHERE id = proof.destination_wallet_id AND identity_id = proof.recipient_id
                  AND purpose = 'personal' AND currency = 'KES' AND state = 'active';
            SELECT ledger_account_id INTO credit_account FROM uvse_finance_wallet
                WHERE id = proof.source_wallet_id AND identity_id = proof.sender_id
                  AND purpose = 'personal' AND currency = 'KES' AND state = 'active';
            IF debit_account IS DISTINCT FROM proof.destination_ledger_id
                OR credit_account IS DISTINCT FROM proof.source_ledger_id
                OR (SELECT count(*) FROM {_ENTRY} WHERE journal_batch_id = batch_ref) <> 2
                OR NOT EXISTS (
                    SELECT 1 FROM {_ENTRY} WHERE journal_batch_id = batch_ref AND account_id = debit_account
                        AND direction = 'debit' AND amount_minor = settlement.amount_minor AND currency = 'KES'
                ) OR NOT EXISTS (
                    SELECT 1 FROM {_ENTRY} WHERE journal_batch_id = batch_ref AND account_id = credit_account
                        AND direction = 'credit' AND amount_minor = settlement.amount_minor AND currency = 'KES'
                )
            THEN
                RAISE EXCEPTION 'Transfer dispute requires the exact compensating journal' USING ERRCODE = '23514';
            END IF;
            PERFORM balance.wallet_id FROM uvse_finance_wallet_balance balance
                WHERE balance.wallet_id IN (proof.source_wallet_id, proof.destination_wallet_id)
                ORDER BY balance.wallet_id FOR UPDATE;
            IF (
                SELECT count(*) FROM uvse_finance_wallet_balance balance
                JOIN uvse_finance_wallet wallet ON wallet.id = balance.wallet_id
                WHERE wallet.id IN (proof.source_wallet_id, proof.destination_wallet_id)
                  AND balance.posted_minor >= balance.held_minor
                  AND balance.posted_minor = coalesce((
                      SELECT sum(CASE WHEN line.direction = 'credit' THEN line.amount_minor ELSE -line.amount_minor END)
                      FROM {_ENTRY} line WHERE line.account_id = wallet.ledger_account_id
                  ), 0)
                  AND balance.held_minor = coalesce((
                      SELECT sum(hold.amount_minor) FROM uvse_finance_hold hold
                      WHERE hold.wallet_id = wallet.id AND hold.state = 'active'
                  ), 0)
            ) <> 2 THEN
                RAISE EXCEPTION 'Transfer dispute cannot debit held funds or bypass wallet reconciliation' USING ERRCODE = '23514';
            END IF;
        END;
        $$;

        CREATE FUNCTION uvse_guard_transfer_dispute_journal() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE
            batch_ref uuid;
        BEGIN
            IF TG_TABLE_NAME = '{_SETTLEMENT}' THEN
                batch_ref := NEW.journal_batch_id;
            ELSIF TG_TABLE_NAME = '{_BATCH}' THEN
                IF NEW.source_type <> '{_SOURCE}' THEN RETURN NULL; END IF;
                batch_ref := NEW.id;
            ELSE
                batch_ref := NEW.journal_batch_id;
                IF NOT EXISTS (SELECT 1 FROM {_BATCH} WHERE id = batch_ref AND source_type = '{_SOURCE}') THEN
                    RETURN NULL;
                END IF;
            END IF;
            PERFORM uvse_require_transfer_dispute_journal(batch_ref);
            RETURN NULL;
        END;
        $$;

        CREATE TRIGGER finance_transfer_dispute_settlement_guard
            BEFORE INSERT OR UPDATE OR DELETE ON {_SETTLEMENT} FOR EACH ROW EXECUTE FUNCTION uvse_guard_transfer_dispute_settlement();
        CREATE TRIGGER finance_transfer_dispute_settlement_retained
            BEFORE TRUNCATE ON {_SETTLEMENT} FOR EACH STATEMENT EXECUTE FUNCTION uvse_guard_transfer_dispute_settlement();
        CREATE CONSTRAINT TRIGGER finance_transfer_dispute_settlement_proof
            AFTER INSERT ON {_SETTLEMENT} DEFERRABLE INITIALLY DEFERRED
            FOR EACH ROW EXECUTE FUNCTION uvse_guard_transfer_dispute_journal();
        CREATE CONSTRAINT TRIGGER finance_transfer_dispute_batch_proof
            AFTER INSERT ON {_BATCH} DEFERRABLE INITIALLY DEFERRED
            FOR EACH ROW WHEN (NEW.source_type = '{_SOURCE}') EXECUTE FUNCTION uvse_guard_transfer_dispute_journal();
        CREATE CONSTRAINT TRIGGER finance_transfer_dispute_entry_proof
            AFTER INSERT ON {_ENTRY} DEFERRABLE INITIALLY DEFERRED
            FOR EACH ROW EXECUTE FUNCTION uvse_guard_transfer_dispute_journal();
    """)


def downgrade() -> None:
    op.execute(f"""
        DO $$ BEGIN
            IF EXISTS (SELECT 1 FROM {_SETTLEMENT}) THEN
                RAISE EXCEPTION 'Transfer dispute settlements require retention before downgrade';
            END IF;
        END $$;
        DROP TRIGGER finance_transfer_dispute_entry_proof ON {_ENTRY};
        DROP TRIGGER finance_transfer_dispute_batch_proof ON {_BATCH};
        CREATE OR REPLACE FUNCTION uvse_finance_transfer_dispute_has_settlement(dispute_ref uuid)
        RETURNS boolean LANGUAGE sql STABLE AS $$ SELECT false $$;
    """)
    op.drop_table(_SETTLEMENT)
    op.execute("DROP FUNCTION uvse_guard_transfer_dispute_journal()")
    op.execute("DROP FUNCTION uvse_require_transfer_dispute_journal(uuid)")
    op.execute("DROP FUNCTION uvse_guard_transfer_dispute_settlement()")
