"""Bind each welfare credit to an immutable own-wallet receipt and exact disclosure."""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0131_welfare_wallet_funding"
down_revision: str | None = "0130_grow_savings_funding"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_RECEIPT = "uvse_finance_welfare_contribution"


def upgrade() -> None:
    op.create_table(
        _RECEIPT,
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("fund_id", sa.Uuid(), nullable=False),
        sa.Column("payer_id", sa.Uuid(), nullable=False),
        sa.Column("membership_id", sa.Uuid(), nullable=False),
        sa.Column("wallet_id", sa.Uuid(), nullable=False),
        sa.Column("amount_minor", sa.BigInteger(), nullable=False),
        sa.Column("disclosure_sha256", sa.String(64), nullable=False),
        sa.Column("posted_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("journal_batch_id", sa.Uuid(), nullable=False, unique=True),
        sa.Column("audit_id", sa.Uuid(), nullable=False, unique=True),
        sa.CheckConstraint("amount_minor > 0", name="amount"),
        sa.CheckConstraint("disclosure_sha256 ~ '^[a-f0-9]{64}$'", name="disclosure_digest"),
        sa.ForeignKeyConstraint(
            ["membership_id", "payer_id"],
            ["uvse_membership.id", "uvse_membership.user_id"],
            name="fk_welfare_contribution_payer",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["fund_id"], ["uvse_finance_welfare_fund.proposal_id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(["wallet_id"], ["uvse_finance_wallet.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(
            ["journal_batch_id"], ["uvse_finance_journal_batch.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(["audit_id"], ["uvse_audit_record.id"], ondelete="RESTRICT"),
    )
    op.create_index("ix_welfare_contribution_payer", _RECEIPT, ["payer_id", "posted_at"])
    op.execute(
        """
        CREATE FUNCTION uvse_welfare_contribution_journal_matches(
            receipt uvse_finance_welfare_contribution, custody_account uuid
        ) RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT EXISTS (
                SELECT 1 FROM uvse_finance_wallet wallet
                JOIN uvse_finance_account wallet_ledger ON wallet_ledger.id = wallet.ledger_account_id
                JOIN uvse_finance_account custody ON custody.id = custody_account
                JOIN uvse_finance_welfare_fund_proposal proposal ON proposal.id = receipt.fund_id
                JOIN uvse_finance_journal_batch journal ON journal.id = receipt.journal_batch_id
                JOIN uvse_audit_record audit ON audit.id = receipt.audit_id
                WHERE wallet.id = receipt.wallet_id
                  AND wallet.identity_id = receipt.payer_id AND wallet.organization_id IS NULL
                  AND wallet.purpose = 'personal' AND wallet.state = 'active' AND wallet.currency = 'KES'
                  AND wallet_ledger.code = 'wallet:identity:' || receipt.payer_id::text || chr(58) || 'personal'
                  AND wallet_ledger.account_type = 'liability' AND wallet_ledger.normal_side = 'credit'
                  AND wallet_ledger.currency = 'KES' AND wallet_ledger.state = 'active'
                  AND custody.code = 'finance:welfare:fund:' || receipt.fund_id::text
                  AND custody.account_type = 'liability' AND custody.normal_side = 'credit'
                  AND custody.currency = 'KES' AND custody.state = 'active'
                  AND NOT EXISTS (
                      SELECT 1 FROM uvse_finance_wallet bound WHERE bound.ledger_account_id = custody.id
                  )
                  AND journal.source_type = 'finance.welfare.fund.contributed'
                  AND journal.source_id = receipt.id
                  AND journal.audit_record_id = audit.id AND journal.posted_at = receipt.posted_at
                  AND audit.action = 'finance.welfare.fund.contributed' AND audit.outcome = 'success'
                  AND audit.actor_type = 'user' AND audit.actor_id = receipt.payer_id
                  AND audit.resource_type = 'finance_welfare_contribution' AND audit.resource_id = receipt.id
                  AND audit.scope_id = proposal.group_id
                  AND audit.details -> 'amount_minor' = to_jsonb(receipt.amount_minor)
                  AND audit.details ->> 'source_wallet_id' = wallet.id::text
                  AND audit.details ->> 'terms_sha256' = 'sha256:' || receipt.disclosure_sha256
                  AND (SELECT count(*) FROM uvse_finance_journal_entry WHERE journal_batch_id = journal.id) = 2
                  AND EXISTS (
                      SELECT 1 FROM uvse_finance_journal_entry debit
                      WHERE debit.journal_batch_id = journal.id AND debit.account_id = wallet.ledger_account_id
                        AND debit.direction = 'debit' AND debit.amount_minor = receipt.amount_minor
                  )
                  AND EXISTS (
                      SELECT 1 FROM uvse_finance_journal_entry credit
                      WHERE credit.journal_batch_id = journal.id AND credit.account_id = custody.id
                        AND credit.direction = 'credit' AND credit.amount_minor = receipt.amount_minor
                  )
            )
        $$;

        CREATE FUNCTION uvse_guard_welfare_contribution() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE
            fund uvse_finance_welfare_fund%ROWTYPE;
            payer_account uuid;
        BEGIN
            IF TG_OP <> 'INSERT' THEN
                RAISE EXCEPTION 'Welfare contribution receipts are immutable' USING ERRCODE = '23514';
            END IF;
            SELECT * INTO STRICT fund FROM uvse_finance_welfare_fund
            WHERE proposal_id = NEW.fund_id FOR UPDATE;
            SELECT ledger_account_id INTO payer_account FROM uvse_finance_wallet
            WHERE id = NEW.wallet_id FOR SHARE NOWAIT;
            PERFORM id FROM uvse_finance_account
            WHERE id IN (payer_account, fund.ledger_account_id) ORDER BY id FOR UPDATE NOWAIT;

            IF fund.closed_at IS NOT NULL
               OR NOT uvse_welfare_contribution_journal_matches(NEW, fund.ledger_account_id)
               OR NOT EXISTS (
                SELECT 1 FROM uvse_finance_welfare_fund_proposal proposal
                JOIN uvse_organization member_group ON member_group.id = proposal.group_id
                JOIN uvse_organization cbo ON cbo.id = member_group.parent_id
                JOIN uvse_organization branch ON branch.id = cbo.parent_id
                JOIN uvse_organization foundation ON foundation.id = branch.parent_id
                JOIN uvse_membership membership ON membership.id = NEW.membership_id
                JOIN uvse_identity payer ON payer.id = membership.user_id
                LEFT JOIN uvse_finance_welfare_residual_terms residual ON residual.proposal_id = proposal.id
                WHERE proposal.id = fund.proposal_id AND clock_timestamp() < proposal.closes_at
                  AND NEW.posted_at >= fund.opened_at AND NEW.posted_at <= clock_timestamp()
                  AND member_group.state = 'active' AND cbo.id = proposal.cbo_id AND cbo.state = 'active'
                  AND branch.id = proposal.branch_id AND branch.state = 'active' AND foundation.state = 'active'
                  AND membership.group_id = proposal.group_id AND membership.cbo_id = proposal.cbo_id
                  AND membership.state = 'active' AND membership.starts_at <= clock_timestamp()
                  AND (membership.expires_at IS NULL OR membership.expires_at > clock_timestamp())
                  AND payer.id = NEW.payer_id AND payer.status = 'active' AND payer.activated_at <= clock_timestamp()
                  AND NEW.disclosure_sha256 = uvse_welfare_use_digest(ARRAY[
                      'uvse.welfare.contribution.v1',
                      proposal.terms_sha256,
                      coalesce(residual.terms_sha256, '')
                  ])
            ) THEN
                RAISE EXCEPTION 'Welfare contribution requires exact disclosed terms and wallet posting'
                    USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;

        CREATE FUNCTION uvse_guard_welfare_credit_receipt() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE
            batch_id uuid;
        BEGIN
            IF TG_TABLE_NAME = 'uvse_finance_journal_batch' THEN
                batch_id := NEW.id;
            ELSE
                batch_id := NEW.journal_batch_id;
                IF NOT EXISTS (
                    SELECT 1 FROM uvse_finance_journal_batch journal
                    WHERE journal.id = batch_id AND journal.source_type = 'finance.welfare.fund.contributed'
                ) AND NOT (
                    NEW.direction = 'credit' AND EXISTS (
                        SELECT 1 FROM uvse_finance_welfare_fund WHERE ledger_account_id = NEW.account_id
                    )
                ) THEN
                    RETURN NULL;
                END IF;
            END IF;
            IF NOT EXISTS (
                SELECT 1 FROM uvse_finance_welfare_contribution receipt
                JOIN uvse_finance_welfare_fund fund ON fund.proposal_id = receipt.fund_id
                WHERE receipt.journal_batch_id = batch_id
                  AND uvse_welfare_contribution_journal_matches(receipt, fund.ledger_account_id)
            ) THEN
                RAISE EXCEPTION 'Welfare custody credit requires an own-wallet receipt and exactly its two journal entries'
                    USING ERRCODE = '23514';
            END IF;
            RETURN NULL;
        END;
        $$;
        """
    )
    op.execute(
        f"CREATE TRIGGER uvse_welfare_contribution_guard BEFORE INSERT OR UPDATE OR DELETE "
        f"ON {_RECEIPT} FOR EACH ROW EXECUTE FUNCTION uvse_guard_welfare_contribution()"
    )
    op.execute(
        f"CREATE TRIGGER uvse_welfare_contribution_retention BEFORE TRUNCATE ON {_RECEIPT} "
        "FOR EACH STATEMENT EXECUTE FUNCTION uvse_guard_welfare_contribution()"
    )
    op.execute(
        "CREATE CONSTRAINT TRIGGER uvse_welfare_credit_receipt AFTER INSERT ON uvse_finance_journal_entry "
        "DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION uvse_guard_welfare_credit_receipt()"
    )
    op.execute(
        "CREATE CONSTRAINT TRIGGER uvse_welfare_credit_batch AFTER INSERT ON uvse_finance_journal_batch "
        "DEFERRABLE INITIALLY DEFERRED FOR EACH ROW "
        "WHEN (NEW.source_type = 'finance.welfare.fund.contributed') "
        "EXECUTE FUNCTION uvse_guard_welfare_credit_receipt()"
    )


def downgrade() -> None:
    op.execute(f"LOCK TABLE {_RECEIPT} IN ACCESS EXCLUSIVE MODE")
    if op.get_bind().scalar(sa.text(f"SELECT EXISTS (SELECT 1 FROM {_RECEIPT})")):
        raise RuntimeError("Welfare contribution receipts must be retained")
    op.execute("DROP TRIGGER uvse_welfare_credit_batch ON uvse_finance_journal_batch")
    op.execute("DROP TRIGGER uvse_welfare_credit_receipt ON uvse_finance_journal_entry")
    op.execute(
        "DROP FUNCTION uvse_welfare_contribution_journal_matches(uvse_finance_welfare_contribution, uuid)"
    )
    op.drop_table(_RECEIPT)
    op.execute("DROP FUNCTION uvse_guard_welfare_credit_receipt()")
    op.execute("DROP FUNCTION uvse_guard_welfare_contribution()")
