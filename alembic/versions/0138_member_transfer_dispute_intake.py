"""Retain auditable member disputes against exact posted transfer allocations."""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0138_member_transfer_dispute"
down_revision: str | None = "0135_grow_matching_budget_fund"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_DISPUTE = "uvse_finance_transfer_dispute"


def upgrade() -> None:
    op.create_table(
        _DISPUTE,
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "transfer_id",
            sa.Uuid(),
            sa.ForeignKey("uvse_finance_request.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column(
            "original_batch_id",
            sa.Uuid(),
            sa.ForeignKey("uvse_finance_journal_batch.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column(
            "destination_wallet_id",
            sa.Uuid(),
            sa.ForeignKey("uvse_finance_wallet.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column(
            "opened_by",
            sa.Uuid(),
            sa.ForeignKey("uvse_identity.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("amount_minor", sa.BigInteger(), nullable=False),
        sa.Column("reason", sa.String(24), nullable=False),
        sa.Column("evidence_id", sa.Uuid(), nullable=True),
        sa.Column("evidence_sha256", sa.String(64), nullable=True),
        sa.Column("opened_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "opened_audit_id",
            sa.Uuid(),
            sa.ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"),
            nullable=False,
            unique=True,
        ),
        sa.UniqueConstraint(
            "transfer_id", "destination_wallet_id", name="uq_finance_transfer_dispute_leg"
        ),
        sa.CheckConstraint("amount_minor > 0", name="amount"),
        sa.CheckConstraint(
            "reason IN ('incorrect_recipient','incorrect_amount','duplicate_transfer','other')",
            name="reason",
        ),
        sa.CheckConstraint(
            "(evidence_id IS NULL AND evidence_sha256 IS NULL) OR "
            "(evidence_id IS NOT NULL AND evidence_sha256 IS NOT NULL AND evidence_sha256 ~ '^[0-9a-f]{64}$')",
            name="private_evidence",
        ),
    )
    op.create_index(
        "ix_finance_transfer_dispute_sender", _DISPUTE, ["opened_by", "opened_at", "id"]
    )
    op.execute(r"""
        CREATE FUNCTION uvse_finance_member_transfer_leg(transfer_ref uuid, wallet_ref uuid, sender_ref uuid)
        RETURNS TABLE (batch_id uuid, recipient_id uuid, amount_minor bigint, settled_at timestamptz)
        LANGUAGE sql STABLE AS $$
            WITH source AS (
                SELECT transfer.*, wallet.ledger_account_id AS sender_ledger
                FROM uvse_finance_request transfer
                JOIN uvse_finance_wallet wallet ON wallet.id = transfer.source_wallet_id
                JOIN uvse_finance_account account ON account.id = wallet.ledger_account_id
                JOIN uvse_finance_journal_batch batch ON batch.id = transfer.journal_batch_id
                JOIN uvse_audit_record audit ON audit.id = transfer.settled_audit_id
                WHERE transfer.id = transfer_ref AND transfer.operation = 'internal_transfer'
                  AND transfer.state = 'posted' AND transfer.currency = 'KES'
                  AND transfer.platform_fee_minor = 0 AND transfer.total_debit_minor = transfer.amount_minor
                  AND transfer.requester_audience = 'client' AND transfer.source_organization_id IS NULL
                  AND transfer.requester_id = sender_ref AND wallet.identity_id = sender_ref
                  AND wallet.organization_id IS NULL AND wallet.purpose = 'personal' AND wallet.currency = 'KES'
                  AND account.code = 'wallet:identity:' || sender_ref::text || '\:personal'
                  AND account.currency = 'KES' AND account.account_type = 'liability' AND account.normal_side = 'credit'
                  AND batch.source_type = 'finance.transfer' AND batch.source_id = transfer.id
                  AND batch.audit_record_id = audit.id
                  AND audit.actor_type = 'user' AND audit.actor_id = sender_ref AND audit.outcome = 'success'
                  AND audit.action = 'finance.transfer.posted' AND audit.resource_type = 'finance_request'
                  AND audit.resource_id = transfer.id
            ), allocations AS (
                SELECT leg.destination_wallet_id AS wallet_id, leg.amount_minor
                FROM source JOIN uvse_finance_request_allocation leg ON leg.request_id = source.id
                UNION ALL
                SELECT source.destination_wallet_id, source.amount_minor FROM source
                WHERE NOT EXISTS (SELECT 1 FROM uvse_finance_request_allocation leg WHERE leg.request_id = source.id)
            ), expected AS (
                SELECT allocations.*, recipient.identity_id, recipient.ledger_account_id
                FROM allocations
                JOIN uvse_finance_wallet recipient ON recipient.id = allocations.wallet_id
                JOIN uvse_finance_account account ON account.id = recipient.ledger_account_id
                WHERE recipient.currency = 'KES' AND (
                    (recipient.identity_id <> sender_ref AND recipient.purpose = 'personal'
                     AND account.code = 'wallet:identity:' || recipient.identity_id::text || '\:personal')
                    OR (recipient.organization_id IS NOT NULL AND recipient.purpose = 'general'
                     AND account.code = 'wallet:organization:' || recipient.organization_id::text || '\:general')
                )
                  AND account.currency = 'KES' AND account.account_type = 'liability' AND account.normal_side = 'credit'
            )
            SELECT source.journal_batch_id, chosen.identity_id, chosen.amount_minor, source.settled_at
            FROM source JOIN expected chosen ON chosen.wallet_id = wallet_ref AND chosen.identity_id IS NOT NULL
            WHERE (SELECT count(*) FROM allocations) = (SELECT count(*) FROM expected)
              AND (SELECT sum(leg.amount_minor) FROM allocations leg) = source.amount_minor
              AND (SELECT count(*) FROM uvse_finance_journal_entry entry
                   WHERE entry.journal_batch_id = source.journal_batch_id) = (SELECT count(*) + 1 FROM expected)
              AND EXISTS (
                  SELECT 1 FROM uvse_finance_journal_entry entry WHERE entry.journal_batch_id = source.journal_batch_id
                    AND entry.direction = 'debit' AND entry.account_id = source.sender_ledger
                    AND entry.amount_minor = source.amount_minor AND entry.currency = 'KES'
              )
              AND NOT EXISTS (
                  SELECT 1 FROM expected leg WHERE NOT EXISTS (
                      SELECT 1 FROM uvse_finance_journal_entry entry WHERE entry.journal_batch_id = source.journal_batch_id
                        AND entry.direction = 'credit' AND entry.account_id = leg.ledger_account_id
                        AND entry.amount_minor = leg.amount_minor AND entry.currency = 'KES'
                  )
              );
        $$;
    """)
    op.execute(f"""
        CREATE FUNCTION uvse_guard_member_transfer_dispute() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP <> 'INSERT' THEN
                RAISE EXCEPTION 'Transfer dispute intake is immutable' USING ERRCODE = '23514';
            END IF;
            IF NOT EXISTS (
                SELECT 1 FROM uvse_finance_member_transfer_leg(NEW.transfer_id, NEW.destination_wallet_id, NEW.opened_by) leg
                JOIN uvse_audit_record audit ON audit.id = NEW.opened_audit_id
                WHERE leg.batch_id = NEW.original_batch_id AND leg.amount_minor = NEW.amount_minor
                  AND NEW.opened_at BETWEEN leg.settled_at AND clock_timestamp()
                  AND audit.action = 'finance.transfer.dispute_opened' AND audit.outcome = 'success'
                  AND audit.actor_type = 'user' AND audit.actor_id = NEW.opened_by
                  AND audit.resource_type = 'finance_transfer_dispute' AND audit.resource_id = NEW.id
                  AND audit.scope_id IS NULL AND audit.details ->> 'purpose' = NEW.reason
            ) THEN
                RAISE EXCEPTION 'Transfer dispute requires its original posted leg and private intake audit'
                    USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE TRIGGER finance_transfer_dispute_proof BEFORE INSERT OR UPDATE OR DELETE ON {_DISPUTE}
            FOR EACH ROW EXECUTE FUNCTION uvse_guard_member_transfer_dispute();
        CREATE TRIGGER finance_transfer_dispute_retention BEFORE TRUNCATE ON {_DISPUTE}
            FOR EACH STATEMENT EXECUTE FUNCTION uvse_guard_member_transfer_dispute();
    """)


def downgrade() -> None:
    op.execute(f"""
        DO $$ BEGIN
            IF EXISTS (SELECT 1 FROM {_DISPUTE}) THEN
                RAISE EXCEPTION 'Transfer dispute records require retention before downgrade';
            END IF;
        END $$;
    """)
    op.drop_table(_DISPUTE)
    op.execute("DROP FUNCTION uvse_guard_member_transfer_dispute()")
    op.execute("DROP FUNCTION uvse_finance_member_transfer_leg(uuid, uuid, uuid)")
