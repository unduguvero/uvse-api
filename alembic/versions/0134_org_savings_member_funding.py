"""Bind collective member funding to an exact own-wallet debit and savings credit."""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0134_org_savings_member_funding"
down_revision: str | None = "0128_welfare_use_decisions"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TABLE = "uvse_finance_organization_savings_member_funding"


def upgrade() -> None:
    op.create_table(
        _TABLE,
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("savings_account_id", sa.Uuid(), nullable=False),
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("payer_id", sa.Uuid(), nullable=False),
        sa.Column("membership_id", sa.Uuid(), nullable=False),
        sa.Column("source_wallet_id", sa.Uuid(), nullable=False),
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
            name="fk_org_savings_funding_member",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["savings_account_id"], ["uvse_finance_savings_account.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(["organization_id"], ["uvse_organization.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(
            ["source_wallet_id"], ["uvse_finance_wallet.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["journal_batch_id"], ["uvse_finance_journal_batch.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(["audit_id"], ["uvse_audit_record.id"], ondelete="RESTRICT"),
    )
    op.create_index("ix_org_savings_funding_payer", _TABLE, ["payer_id", "posted_at"])
    op.execute(
        f"""
        CREATE FUNCTION uvse_guard_org_savings_member_funding() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE
            separator bytea := decode('00', 'hex');
        BEGIN
            IF TG_OP <> 'INSERT' THEN
                RAISE EXCEPTION 'Collective savings contribution receipts are immutable' USING ERRCODE = '23514';
            END IF;
            IF NEW.posted_at > clock_timestamp() OR NOT EXISTS (
                SELECT 1 FROM uvse_finance_savings_account savings
                JOIN uvse_organization target ON target.id = savings.owner_organization_id
                JOIN uvse_finance_account destination ON destination.id = savings.ledger_account_id
                JOIN uvse_membership member ON member.id = NEW.membership_id
                JOIN uvse_identity payer ON payer.id = member.user_id
                JOIN uvse_finance_wallet wallet ON wallet.id = NEW.source_wallet_id
                JOIN uvse_finance_account source ON source.id = wallet.ledger_account_id
                JOIN uvse_finance_journal_batch journal ON journal.id = NEW.journal_batch_id
                JOIN uvse_audit_record audit ON audit.id = NEW.audit_id
                JOIN uvse_organization cbo ON cbo.id = member.cbo_id
                JOIN uvse_organization branch ON branch.id = cbo.parent_id
                JOIN uvse_organization foundation ON foundation.id = branch.parent_id
                LEFT JOIN uvse_organization member_group ON member_group.id = member.group_id
                WHERE savings.id = NEW.savings_account_id AND savings.owner_type = 'organization'
                  AND savings.owner_organization_kind = target.kind AND target.id = NEW.organization_id
                  AND savings.state = 'active' AND savings.currency = 'KES' AND target.state = 'active'
                  AND (
                      (target.kind = 'group' AND target.id = member_group.id AND savings.purpose = 'group_savings'
                       AND destination.code = 'finance:savings:group_savings:' || target.id::text)
                      OR (target.kind = 'cbo' AND target.id = cbo.id AND savings.purpose = 'cbo_savings'
                          AND destination.code = 'finance:mgr:savings:' || target.id::text)
                  )
                  AND (member_group.id IS NULL OR
                       (member_group.state = 'active' AND member_group.parent_id = cbo.id))
                  AND cbo.kind = 'cbo' AND cbo.state = 'active' AND branch.kind = 'branch'
                  AND branch.state = 'active' AND foundation.kind = 'foundation' AND foundation.state = 'active'
                  AND destination.state = 'active' AND destination.account_type = 'liability'
                  AND destination.normal_side = 'credit' AND destination.currency = 'KES'
                  AND (
                      SELECT coalesce(sum(CASE WHEN entry.direction = 'credit'
                                              THEN entry.amount_minor ELSE -entry.amount_minor END), 0)
                      FROM uvse_finance_journal_entry entry WHERE entry.account_id = destination.id
                  ) BETWEEN NEW.amount_minor AND 9223372036854775807
                  AND NOT EXISTS (
                      SELECT 1 FROM uvse_finance_wallet impostor WHERE impostor.ledger_account_id = destination.id
                  )
                  AND payer.id = NEW.payer_id AND payer.status = 'active' AND payer.activated_at <= clock_timestamp()
                  AND member.state = 'active' AND member.starts_at <= clock_timestamp()
                  AND (member.expires_at IS NULL OR member.expires_at > clock_timestamp())
                  AND wallet.identity_id = payer.id AND wallet.organization_id IS NULL
                  AND wallet.state = 'active' AND wallet.purpose = 'personal' AND wallet.currency = 'KES'
                  AND source.code = concat_ws(chr(58), 'wallet', 'identity', payer.id::text, 'personal')
                  AND source.state = 'active' AND source.account_type = 'liability'
                  AND source.normal_side = 'credit' AND source.currency = 'KES'
                  AND NEW.disclosure_sha256 = encode(sha256(
                      convert_to('uvse.organization.savings.member-funding.v1', 'UTF8') || separator ||
                      convert_to(target.id::text, 'UTF8') || separator || convert_to(target.kind, 'UTF8') ||
                      separator || convert_to('organization', 'UTF8')
                  ), 'hex')
                  AND journal.source_type = 'finance.savings.organization.member_funded'
                  AND journal.source_id = NEW.id AND journal.posted_at = NEW.posted_at
                  AND journal.audit_record_id = audit.id
                  AND audit.action = 'finance.savings.organization.member_funded' AND audit.outcome = 'success'
                  AND audit.actor_type = 'user' AND audit.actor_id = payer.id
                  AND audit.resource_type = 'finance_organization_savings_member_contribution'
                  AND audit.resource_id = NEW.id AND audit.scope_id = target.id
                  AND audit.details -> 'amount_minor' = to_jsonb(NEW.amount_minor)
                  AND audit.details ->> 'source_wallet_id' = wallet.id::text
                  AND audit.details ->> 'terms_sha256' = 'sha256:' || NEW.disclosure_sha256
                  AND (SELECT count(*) FROM uvse_finance_journal_entry WHERE journal_batch_id = journal.id) = 2
                  AND EXISTS (SELECT 1 FROM uvse_finance_journal_entry entry
                      WHERE entry.journal_batch_id = journal.id AND entry.account_id = source.id
                        AND entry.amount_minor = NEW.amount_minor AND entry.direction = 'debit')
                  AND EXISTS (SELECT 1 FROM uvse_finance_journal_entry entry
                      WHERE entry.journal_batch_id = journal.id AND entry.account_id = destination.id
                        AND entry.amount_minor = NEW.amount_minor AND entry.direction = 'credit')
            ) THEN
                RAISE EXCEPTION 'Collective savings contribution requires exact own-wallet and organization custody'
                    USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;

        CREATE FUNCTION uvse_guard_org_savings_funding_journal() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE
            batch uvse_finance_journal_batch%ROWTYPE;
        BEGIN
            IF TG_TABLE_NAME = 'uvse_finance_journal_batch' THEN
                batch := NEW;
            ELSE
                SELECT * INTO STRICT batch FROM uvse_finance_journal_batch WHERE id = NEW.journal_batch_id;
            END IF;
            IF batch.source_type = 'finance.savings.organization.member_funded' AND NOT EXISTS (
                SELECT 1 FROM {_TABLE} receipt
                WHERE receipt.journal_batch_id = batch.id AND receipt.id = batch.source_id
                  AND (SELECT count(*) FROM uvse_finance_journal_entry WHERE journal_batch_id = batch.id) = 2
            ) THEN
                RAISE EXCEPTION 'Collective savings funding journal requires its exact two entries and receipt'
                    USING ERRCODE = '23514';
            END IF;
            RETURN NULL;
        END;
        $$;

        CREATE FUNCTION uvse_guard_org_savings_wallet_binding() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF EXISTS (
                SELECT 1 FROM uvse_finance_account ledger
                WHERE ledger.id = NEW.ledger_account_id
                  AND (
                    ledger.code LIKE 'finance:savings:group_savings:%'
                    OR ledger.code LIKE 'finance:mgr:savings:%'
                  )
            ) OR EXISTS (
                SELECT 1 FROM uvse_finance_savings_account savings
                WHERE savings.ledger_account_id = NEW.ledger_account_id
                  AND savings.purpose IN ('group_savings', 'cbo_savings')
            ) THEN
                RAISE EXCEPTION 'Collective savings cannot be mapped to a spendable wallet'
                    USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;
        """
    )
    op.execute(
        f"CREATE TRIGGER uvse_org_savings_member_funding_guard BEFORE INSERT OR UPDATE OR DELETE "
        f"ON {_TABLE} FOR EACH ROW EXECUTE FUNCTION uvse_guard_org_savings_member_funding()"
    )
    op.execute(
        f"CREATE TRIGGER uvse_org_savings_member_funding_retention BEFORE TRUNCATE ON {_TABLE} "
        "FOR EACH STATEMENT EXECUTE FUNCTION uvse_guard_org_savings_member_funding()"
    )
    op.execute(
        "CREATE CONSTRAINT TRIGGER uvse_org_savings_member_funding_journal AFTER INSERT "
        "ON uvse_finance_journal_batch DEFERRABLE INITIALLY DEFERRED FOR EACH ROW "
        "EXECUTE FUNCTION uvse_guard_org_savings_funding_journal()"
    )
    op.execute(
        "CREATE CONSTRAINT TRIGGER uvse_org_savings_member_funding_entries AFTER INSERT "
        "ON uvse_finance_journal_entry DEFERRABLE INITIALLY DEFERRED FOR EACH ROW "
        "EXECUTE FUNCTION uvse_guard_org_savings_funding_journal()"
    )
    op.execute(
        "CREATE TRIGGER uvse_org_savings_wallet_binding BEFORE INSERT OR UPDATE OF ledger_account_id "
        "ON uvse_finance_wallet FOR EACH ROW EXECUTE FUNCTION uvse_guard_org_savings_wallet_binding()"
    )


def downgrade() -> None:
    op.execute(f"LOCK TABLE {_TABLE} IN ACCESS EXCLUSIVE MODE")
    if op.get_bind().scalar(sa.text(f"SELECT EXISTS (SELECT 1 FROM {_TABLE})")):
        raise RuntimeError("Collective savings member funding history must be retained")
    op.execute("DROP TRIGGER uvse_org_savings_member_funding_journal ON uvse_finance_journal_batch")
    op.execute("DROP TRIGGER uvse_org_savings_member_funding_entries ON uvse_finance_journal_entry")
    op.execute("DROP TRIGGER uvse_org_savings_wallet_binding ON uvse_finance_wallet")
    op.drop_table(_TABLE)
    op.execute("DROP FUNCTION uvse_guard_org_savings_funding_journal()")
    op.execute("DROP FUNCTION uvse_guard_org_savings_wallet_binding()")
    op.execute("DROP FUNCTION uvse_guard_org_savings_member_funding()")
