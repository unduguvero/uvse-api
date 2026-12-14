"""Post case-specific welfare payments from reconciled dedicated custody."""

from collections.abc import Sequence
from uuid import UUID

import sqlalchemy as sa

from alembic import op

revision: str = "0133_welfare_settlement"
down_revision: str | None = "0131_welfare_wallet_funding"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TABLE = "uvse_finance_welfare_settlement"
_BATCH = "uvse_finance_journal_batch"
_SOURCE = "finance.welfare.use.settled"


def _fk(name: str, target: str, *, primary_key: bool = False) -> sa.Column[UUID]:
    return sa.Column(
        name,
        sa.Uuid(),
        sa.ForeignKey(target, ondelete="RESTRICT"),
        primary_key=primary_key,
        nullable=False,
    )


def _journal_guard(*, permit_settlement: bool) -> None:
    typed_debit = (
        """
            IF FOUND AND NEW.direction = 'debit' AND EXISTS (
                SELECT 1 FROM uvse_finance_journal_batch
                WHERE id = NEW.journal_batch_id AND source_type = 'finance.welfare.use.settled'
            ) THEN
                RETURN NEW;
            END IF;
    """
        if permit_settlement
        else ""
    )
    op.execute(
        f"""
        CREATE OR REPLACE FUNCTION uvse_guard_welfare_journal_line() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE
            closed timestamptz;
        BEGIN
            SELECT closed_at INTO closed FROM uvse_finance_welfare_fund
            WHERE ledger_account_id = NEW.account_id FOR SHARE;
            {typed_debit}
            IF FOUND AND (closed IS NOT NULL OR NEW.direction <> 'credit') THEN
                RAISE EXCEPTION 'Welfare custody requires a governed settlement'
                    USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$
        """
    )


def upgrade() -> None:
    op.create_table(
        _TABLE,
        _fk("case_id", "uvse_finance_welfare_use_case.id", primary_key=True),
        _fk("fund_id", "uvse_finance_welfare_fund.proposal_id"),
        _fk("cbo_decision_id", "uvse_finance_welfare_use_decision.id"),
        _fk("branch_decision_id", "uvse_finance_welfare_use_decision.id"),
        _fk("wallet_id", "uvse_finance_wallet.id"),
        _fk("wallet_ledger_account_id", "uvse_finance_account.id"),
        sa.Column("amount_minor", sa.BigInteger(), nullable=False),
        sa.Column("posted_at", sa.DateTime(timezone=True), nullable=False),
        _fk("journal_batch_id", f"{_BATCH}.id"),
        _fk("audit_id", "uvse_audit_record.id"),
        sa.CheckConstraint("amount_minor > 0", name="amount"),
        sa.UniqueConstraint("journal_batch_id", name="uq_welfare_settlement_journal"),
        sa.UniqueConstraint("audit_id", name="uq_welfare_settlement_audit"),
    )
    op.create_index("ix_uvse_finance_welfare_settlement_fund_id", _TABLE, ["fund_id"])
    op.execute(
        f"""
        CREATE FUNCTION uvse_welfare_batch_lines_match(
            batch_ref uuid, custody_ref uuid, custody_direction text,
            wallet_code text, wallet_ref uuid, exact_amount bigint
        ) RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT (
                SELECT count(*) FROM uvse_finance_journal_entry line WHERE line.journal_batch_id = batch_ref
            ) = 2 AND EXISTS (
                SELECT 1 FROM uvse_finance_journal_entry line
                WHERE line.journal_batch_id = batch_ref AND line.account_id = custody_ref
                  AND line.direction = custody_direction AND line.amount_minor = exact_amount
                  AND line.currency = 'KES'
            ) AND EXISTS (
                SELECT 1 FROM uvse_finance_journal_entry line
                JOIN uvse_finance_account account ON account.id = line.account_id
                WHERE line.journal_batch_id = batch_ref AND line.account_id <> custody_ref
                  AND (wallet_ref IS NULL OR line.account_id = wallet_ref)
                  AND line.direction = CASE custody_direction WHEN 'credit' THEN 'debit' ELSE 'credit' END
                  AND line.amount_minor = exact_amount AND line.currency = 'KES'
                  AND account.code = wallet_code AND account.currency = 'KES'
                  AND account.account_type = 'liability' AND account.normal_side = 'credit'
            )
        $$;

        CREATE FUNCTION uvse_welfare_custody_amounts(fund_ref uuid)
        RETURNS TABLE (funded_minor numeric, balance_minor numeric)
        LANGUAGE sql STABLE AS $$
            SELECT receipts.funded, receipts.funded - receipts.paid
            FROM uvse_finance_welfare_fund fund
            JOIN uvse_finance_welfare_fund_proposal proposal ON proposal.id = fund.proposal_id
            JOIN uvse_finance_account account ON account.id = fund.ledger_account_id
            CROSS JOIN LATERAL (
                SELECT
                    coalesce(sum(proof.amount_minor) FILTER (WHERE proof.fund_direction = 'credit'), 0) funded,
                    coalesce(sum(proof.amount_minor) FILTER (WHERE proof.fund_direction = 'debit'), 0) paid,
                    count(*) FILTER (WHERE journal.id IS NULL OR NOT uvse_welfare_batch_lines_match(
                        proof.journal_batch_id, fund.ledger_account_id, proof.fund_direction,
                        proof.wallet_code, proof.wallet_ref, proof.amount_minor
                    )) malformed
                FROM (
                    SELECT receipt.journal_batch_id, receipt.id AS source_id,
                           'finance.welfare.fund.contributed' AS source_type, 'credit' AS fund_direction,
                           receipt.audit_id, receipt.posted_at, receipt.amount_minor,
                           'wallet:identity:' || receipt.payer_id::text || chr(58) || 'personal' AS wallet_code,
                           NULL::uuid AS wallet_ref
                    FROM uvse_finance_welfare_contribution receipt WHERE receipt.fund_id = fund_ref
                    UNION ALL
                    SELECT posted.journal_batch_id, posted.case_id, '{_SOURCE}', 'debit',
                           posted.audit_id, posted.posted_at, posted.amount_minor,
                           'wallet:identity:' || proposal.beneficiary_id::text || chr(58) || 'personal',
                           posted.wallet_ledger_account_id
                    FROM {_TABLE} posted WHERE posted.fund_id = fund_ref
                ) proof
                LEFT JOIN {_BATCH} journal ON journal.id = proof.journal_batch_id
                    AND journal.source_type = proof.source_type AND journal.source_id = proof.source_id
                    AND journal.audit_record_id = proof.audit_id AND journal.posted_at = proof.posted_at
                    AND journal.state = 'posted'
            ) receipts
            CROSS JOIN LATERAL (
                SELECT coalesce(sum(line.amount_minor) FILTER (WHERE line.direction = 'credit'), 0) credits,
                       coalesce(sum(line.amount_minor) FILTER (WHERE line.direction = 'debit'), 0) debits
                FROM uvse_finance_journal_entry line WHERE line.account_id = fund.ledger_account_id
            ) ledger
            WHERE fund.proposal_id = fund_ref AND receipts.malformed = 0
              AND ledger.credits = receipts.funded AND ledger.debits = receipts.paid
              AND receipts.funded - receipts.paid BETWEEN 0 AND 9223372036854775807
              AND account.code = 'finance:welfare:fund:' || fund_ref::text AND account.state = 'active'
              AND account.account_type = 'liability' AND account.normal_side = 'credit'
              AND account.currency = 'KES'
              AND NOT EXISTS (
                  SELECT 1 FROM uvse_finance_wallet wallet WHERE wallet.ledger_account_id = account.id
              )
        $$;

        CREATE FUNCTION uvse_welfare_use_capacity(fund_ref uuid, usage_kind text, except_case uuid)
        RETURNS TABLE (funded_minor numeric, available_minor numeric)
        LANGUAGE sql STABLE AS $$
            SELECT amounts.funded_minor, amounts.balance_minor - coalesce((
                SELECT sum(evidence.amount_minor)
                FROM uvse_finance_welfare_use_case evidence
                WHERE evidence.fund_id = fund_ref AND evidence.kind = usage_kind
                  AND evidence.id IS DISTINCT FROM except_case
                  AND NOT EXISTS (SELECT 1 FROM {_TABLE} posted WHERE posted.case_id = evidence.id)
                  AND NOT EXISTS (
                      SELECT 1 FROM uvse_finance_welfare_use_decision veto
                      WHERE veto.case_id = evidence.id AND veto.decision = 'declined'
                  )
            ), 0)
            FROM uvse_welfare_custody_amounts(fund_ref) amounts
        $$;

        CREATE FUNCTION uvse_require_welfare_settlement(batch_ref uuid)
        RETURNS void LANGUAGE plpgsql AS $$
        DECLARE
            receipt {_TABLE}%ROWTYPE;
            evidence uvse_finance_welfare_use_case%ROWTYPE;
            form uvse_finance_welfare_fund_proposal%ROWTYPE;
            fund uvse_finance_welfare_fund%ROWTYPE;
            cbo uvse_finance_welfare_use_decision%ROWTYPE;
            branch uvse_finance_welfare_use_decision%ROWTYPE;
            checked_at timestamptz;
            funded numeric;
            remaining numeric;
            binding text;
        BEGIN
            IF current_setting('transaction_isolation') NOT IN ('read committed', 'read uncommitted') THEN
                RAISE EXCEPTION 'Welfare settlement requires current custody visibility' USING ERRCODE = '23514';
            END IF;
            SELECT * INTO receipt FROM {_TABLE} WHERE journal_batch_id = batch_ref;
            SELECT * INTO fund FROM uvse_finance_welfare_fund WHERE proposal_id = receipt.fund_id FOR UPDATE;
            SELECT * INTO form FROM uvse_finance_welfare_fund_proposal WHERE id = fund.proposal_id;
            SELECT * INTO evidence FROM uvse_finance_welfare_use_case
            WHERE id = receipt.case_id AND fund_id = fund.proposal_id;
            SELECT * INTO branch FROM uvse_finance_welfare_use_decision
            WHERE id = receipt.branch_decision_id AND case_id = evidence.id
              AND case_sha256 = evidence.case_sha256 AND side = 'branch' AND decision = 'approved';
            SELECT * INTO cbo FROM uvse_finance_welfare_use_decision
            WHERE id = receipt.cbo_decision_id AND case_id = evidence.id
              AND case_sha256 = evidence.case_sha256 AND side = 'cbo' AND decision = 'approved';
            IF branch.id IS NULL OR cbo.id IS NULL OR receipt.amount_minor IS DISTINCT FROM evidence.amount_minor THEN
                RAISE EXCEPTION 'Welfare settlement requires the exact dual-approved case' USING ERRCODE = '23514';
            END IF;

            PERFORM id FROM uvse_identity WHERE id IN (
                form.beneficiary_id, form.proposer_id, evidence.requester_id, cbo.reviewer_id, branch.reviewer_id
            ) ORDER BY id FOR SHARE NOWAIT;
            PERFORM id FROM uvse_admin_assignment WHERE id IN (
                evidence.requester_assignment_id, cbo.reviewer_assignment_id, branch.reviewer_assignment_id
            ) ORDER BY id FOR SHARE NOWAIT;
            PERFORM id FROM uvse_finance_wallet WHERE id = receipt.wallet_id FOR SHARE NOWAIT;
            PERFORM id FROM uvse_finance_account WHERE id = receipt.wallet_ledger_account_id FOR SHARE NOWAIT;
            PERFORM id FROM uvse_membership WHERE id = form.beneficiary_membership_id FOR SHARE NOWAIT;
            PERFORM id FROM uvse_organization WHERE id IN (
                form.group_id, form.cbo_id, form.branch_id,
                (SELECT parent_id FROM uvse_organization WHERE id = form.branch_id)
            ) ORDER BY id FOR SHARE NOWAIT;
            checked_at := clock_timestamp();
            IF receipt.posted_at < greatest(branch.decided_at, cbo.decided_at, fund.opened_at)
                OR receipt.posted_at > checked_at
                OR (evidence.kind = 'payout' AND (
                    fund.closed_at IS NOT NULL OR checked_at >= form.closes_at
                )) OR (evidence.kind = 'residual_beneficiary' AND (
                    fund.closed_at IS NULL OR receipt.posted_at < fund.closed_at OR NOT EXISTS (
                        SELECT 1 FROM uvse_finance_welfare_residual_terms terms
                        WHERE terms.proposal_id = form.id AND terms.disposition = 'pay_verified_beneficiary'
                    )
                )) THEN
                RAISE EXCEPTION 'Welfare settlement is outside the disclosed lifecycle' USING ERRCODE = '23514';
            END IF;
            IF NOT EXISTS (
                SELECT 1 FROM uvse_organization member_group
                JOIN uvse_organization cbo_org ON cbo_org.id = member_group.parent_id
                JOIN uvse_organization branch_org ON branch_org.id = cbo_org.parent_id
                JOIN uvse_organization foundation ON foundation.id = branch_org.parent_id
                WHERE member_group.id = form.group_id AND member_group.kind = 'group' AND member_group.state = 'active'
                  AND cbo_org.id = form.cbo_id AND cbo_org.kind = 'cbo' AND cbo_org.state = 'active'
                  AND branch_org.id = form.branch_id AND branch_org.kind = 'branch' AND branch_org.state = 'active'
                  AND foundation.kind = 'foundation' AND foundation.state = 'active'
            ) OR NOT uvse_welfare_use_authority(
                evidence.requester_assignment_id, evidence.requester_id, form.group_id, 'group', 'group_leader'
            ) OR NOT uvse_welfare_use_authority(
                cbo.reviewer_assignment_id, cbo.reviewer_id, form.cbo_id, 'cbo', 'cbo_admin'
            ) OR NOT uvse_welfare_use_authority(
                branch.reviewer_assignment_id, branch.reviewer_id, form.branch_id, 'branch', 'branch_admin'
            ) OR EXISTS (
                SELECT 1 FROM unnest(ARRAY[cbo.reviewer_id, branch.reviewer_id]) AS reviewer(id)
                CROSS JOIN unnest(ARRAY[evidence.requester_id, form.proposer_id, form.beneficiary_id]) AS interested(id)
                WHERE uvse_welfare_use_same_person(reviewer.id, interested.id)
            ) OR uvse_welfare_use_same_person(cbo.reviewer_id, branch.reviewer_id)
              OR NOT EXISTS (
                SELECT 1 FROM uvse_membership member
                JOIN uvse_identity beneficiary ON beneficiary.id = member.user_id
                JOIN uvse_finance_wallet wallet ON wallet.identity_id = beneficiary.id
                JOIN uvse_finance_account account ON account.id = wallet.ledger_account_id
                WHERE member.id = form.beneficiary_membership_id AND beneficiary.id = form.beneficiary_id
                  AND member.state = 'active' AND member.starts_at <= checked_at
                  AND (member.expires_at IS NULL OR member.expires_at > checked_at)
                  AND member.group_id = form.group_id AND member.cbo_id = form.cbo_id
                  AND beneficiary.status = 'active' AND beneficiary.activated_at <= checked_at
                  AND wallet.id = receipt.wallet_id AND wallet.organization_id IS NULL
                  AND wallet.purpose = 'personal' AND wallet.state = 'active' AND wallet.currency = 'KES'
                  AND account.id = receipt.wallet_ledger_account_id AND account.id <> fund.ledger_account_id
                  AND account.code = 'wallet:identity:' || form.beneficiary_id::text || chr(58) || 'personal'
                  AND account.currency = 'KES' AND account.state = 'active'
                  AND account.account_type = 'liability' AND account.normal_side = 'credit'
            ) THEN
                RAISE EXCEPTION 'Welfare settlement requires independent authority and exact beneficiary wallet'
                    USING ERRCODE = '23514';
            END IF;
            SELECT capacity.funded_minor, capacity.available_minor INTO funded, remaining
            FROM uvse_welfare_use_capacity(form.id, evidence.kind, evidence.id) capacity;
            IF funded IS NULL OR remaining < 0 OR (
                evidence.kind = 'payout' AND NOT form.allow_partial_before_target AND funded < form.target_minor
            ) THEN
                RAISE EXCEPTION 'Welfare settlement requires reconciled unencumbered custody' USING ERRCODE = '23514';
            END IF;

            binding := 'sha256:' || uvse_welfare_use_digest(ARRAY[
                'uvse.welfare.settlement.v1', form.id::text, evidence.id::text, evidence.case_sha256,
                evidence.audit_id::text, cbo.audit_id::text, branch.audit_id::text, branch.reviewer_assignment_id::text,
                form.beneficiary_id::text, receipt.wallet_id::text, receipt.wallet_ledger_account_id::text,
                receipt.amount_minor::text
            ]);
            IF NOT EXISTS (
                SELECT 1 FROM {_BATCH} journal
                JOIN uvse_audit_record audit ON audit.id = journal.audit_record_id
                WHERE journal.id = batch_ref AND journal.source_id = evidence.id AND journal.source_type = '{_SOURCE}'
                  AND journal.state = 'posted' AND journal.posted_at = receipt.posted_at
                  AND audit.id = receipt.audit_id AND audit.action = '{_SOURCE}' AND audit.actor_type = 'user'
                  AND audit.actor_id = branch.reviewer_id AND audit.scope_id = form.branch_id AND audit.outcome = 'success'
                  AND audit.resource_type = 'finance_welfare_use_case' AND audit.resource_id = evidence.id
                  AND audit.details->>'terms_sha256' = binding AND audit.details->>'state' = 'posted'
                  AND audit.details->>'assignment_id' = branch.reviewer_assignment_id::text
                  AND audit.details->'amount_minor' = to_jsonb(receipt.amount_minor)
                  AND uvse_welfare_batch_lines_match(
                      batch_ref, fund.ledger_account_id, 'debit',
                      'wallet:identity:' || form.beneficiary_id::text || chr(58) || 'personal',
                      receipt.wallet_ledger_account_id, receipt.amount_minor
                  )
            ) THEN
                RAISE EXCEPTION 'Welfare settlement requires exact immutable wallet posting' USING ERRCODE = '23514';
            END IF;
        END;
        $$;

        CREATE FUNCTION uvse_welfare_settlement_receipt_guard()
        RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP <> 'INSERT' THEN
                RAISE EXCEPTION 'Welfare settlement receipts are immutable' USING ERRCODE = '23514';
            END IF;
            PERFORM uvse_require_welfare_settlement(NEW.journal_batch_id);
            RETURN NEW;
        END;
        $$;

        CREATE FUNCTION uvse_welfare_settlement_batch_guard()
        RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            PERFORM uvse_require_welfare_settlement(NEW.id);
            RETURN NEW;
        END;
        $$;

        CREATE FUNCTION uvse_welfare_settlement_entry_guard()
        RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF EXISTS (
                SELECT 1 FROM uvse_finance_journal_batch
                WHERE id = NEW.journal_batch_id AND source_type = '{_SOURCE}'
            ) AND NOT EXISTS (
                SELECT 1 FROM {_TABLE} posted
                JOIN uvse_finance_welfare_fund fund ON fund.proposal_id = posted.fund_id
                JOIN uvse_finance_welfare_fund_proposal proposal ON proposal.id = fund.proposal_id
                WHERE posted.journal_batch_id = NEW.journal_batch_id
                  AND uvse_welfare_batch_lines_match(
                      posted.journal_batch_id, fund.ledger_account_id, 'debit',
                      'wallet:identity:' || proposal.beneficiary_id::text || chr(58) || 'personal',
                      posted.wallet_ledger_account_id, posted.amount_minor
                  )
            ) THEN
                RAISE EXCEPTION 'Welfare settlement requires its original two journal lines' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;
        """
    )
    op.execute(
        f"CREATE TRIGGER welfare_settlement_check AFTER INSERT ON {_TABLE} "
        "FOR EACH ROW EXECUTE FUNCTION uvse_welfare_settlement_receipt_guard()"
    )
    op.execute(
        f"CREATE TRIGGER welfare_settlement_immutable BEFORE UPDATE OR DELETE ON {_TABLE} "
        "FOR EACH ROW EXECUTE FUNCTION uvse_welfare_settlement_receipt_guard()"
    )
    op.execute(
        f"CREATE TRIGGER welfare_settlement_retention BEFORE TRUNCATE ON {_TABLE} "
        "FOR EACH STATEMENT EXECUTE FUNCTION uvse_welfare_settlement_receipt_guard()"
    )
    op.execute(
        f"CREATE CONSTRAINT TRIGGER welfare_settlement_batch_proof AFTER INSERT ON {_BATCH} "
        f"DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.source_type = '{_SOURCE}') "
        "EXECUTE FUNCTION uvse_welfare_settlement_batch_guard()"
    )
    op.execute(
        "CREATE CONSTRAINT TRIGGER welfare_settlement_entry_proof AFTER INSERT ON uvse_finance_journal_entry "
        "DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION uvse_welfare_settlement_entry_guard()"
    )
    _journal_guard(permit_settlement=True)
    _use_guard(settlement_aware=True)


def downgrade() -> None:
    op.execute(f"LOCK TABLE {_TABLE} IN ACCESS EXCLUSIVE MODE")
    if op.get_bind().scalar(sa.text(f"SELECT EXISTS (SELECT 1 FROM {_TABLE})")):
        raise RuntimeError("Welfare settlement history must be retained")
    _journal_guard(permit_settlement=False)
    _use_guard(settlement_aware=False)
    op.execute("DROP TRIGGER welfare_settlement_entry_proof ON uvse_finance_journal_entry")
    op.execute(f"DROP TRIGGER welfare_settlement_batch_proof ON {_BATCH}")
    op.drop_table(_TABLE)
    op.execute("DROP FUNCTION uvse_welfare_settlement_entry_guard()")
    op.execute("DROP FUNCTION uvse_welfare_settlement_batch_guard()")
    op.execute("DROP FUNCTION uvse_welfare_settlement_receipt_guard()")
    op.execute("DROP FUNCTION uvse_require_welfare_settlement(uuid)")
    op.execute("DROP FUNCTION uvse_welfare_use_capacity(uuid, text, uuid)")
    op.execute("DROP FUNCTION uvse_welfare_custody_amounts(uuid)")
    op.execute("DROP FUNCTION uvse_welfare_batch_lines_match(uuid, uuid, text, text, uuid, bigint)")


def _use_guard(*, settlement_aware: bool) -> None:
    # Replace the 0128 trigger function without replaying any prior revision.
    capacity = (
        """
                SELECT amount.funded_minor, amount.available_minor INTO funded, custody
                FROM uvse_welfare_use_capacity(fund.proposal_id, evidence.kind, evidence.id) amount;
                IF custody IS NULL OR custody < evidence.amount_minor OR
                   (evidence.kind = 'payout' AND funded < proposal.target_minor
                    AND NOT proposal.allow_partial_before_target) THEN
    """
        if settlement_aware
        else """
                SELECT coalesce(sum(CASE direction WHEN 'credit' THEN amount_minor ELSE -amount_minor END), 0)
                INTO custody FROM uvse_finance_journal_entry WHERE account_id = fund.ledger_account_id;
                SELECT coalesce(sum(case_row.amount_minor), 0) INTO reserved
                FROM uvse_finance_welfare_use_case case_row
                WHERE case_row.fund_id = fund.proposal_id AND case_row.kind = evidence.kind
                  AND case_row.id <> evidence.id AND NOT EXISTS (
                      SELECT 1 FROM uvse_finance_welfare_use_decision veto
                      WHERE veto.case_id = case_row.id AND veto.decision = 'declined'
                  );
                IF custody - reserved < evidence.amount_minor OR
                   (evidence.kind = 'payout' AND custody < proposal.target_minor
                    AND NOT proposal.allow_partial_before_target) THEN
    """
    )
    op.execute(
        f"""
        CREATE OR REPLACE FUNCTION uvse_guard_welfare_use_evidence() RETURNS trigger
        LANGUAGE plpgsql AS $$
        DECLARE
            deciding boolean := TG_TABLE_NAME = 'uvse_finance_welfare_use_decision';
            requires_funds boolean := true;
            proposal uvse_finance_welfare_fund_proposal%ROWTYPE;
            fund uvse_finance_welfare_fund%ROWTYPE;
            evidence uvse_finance_welfare_use_case%ROWTYPE;
            previous uvse_finance_welfare_use_decision%ROWTYPE;
            audit uvse_audit_record%ROWTYPE;
            residual_digest text;
            custody numeric;
            reserved numeric;
            funded numeric;
            scope_id uuid;
        BEGIN
            IF TG_OP <> 'INSERT' THEN
                RAISE EXCEPTION 'Welfare use evidence is immutable' USING ERRCODE = '23514';
            END IF;
            -- Use a fresh statement snapshot after obtaining the shared fund lock.
            IF current_setting('transaction_isolation') NOT IN ('read committed', 'read uncommitted') THEN
                RAISE EXCEPTION 'Welfare use requires current custody visibility' USING ERRCODE = '23514';
            END IF;
            IF deciding THEN
                requires_funds := NEW.decision = 'approved';
                SELECT * INTO STRICT evidence FROM uvse_finance_welfare_use_case WHERE id = NEW.case_id;
            ELSE
                evidence := NEW;
            END IF;
            SELECT * INTO STRICT fund FROM uvse_finance_welfare_fund
            WHERE proposal_id = evidence.fund_id FOR UPDATE;
            SELECT * INTO STRICT proposal FROM uvse_finance_welfare_fund_proposal
            WHERE id = evidence.fund_id;
            SELECT * INTO STRICT audit FROM uvse_audit_record WHERE id = NEW.audit_id;
            IF NOT EXISTS (
                SELECT 1 FROM uvse_organization g
                JOIN uvse_organization c ON c.id = g.parent_id
                JOIN uvse_organization b ON b.id = c.parent_id
                JOIN uvse_organization f ON f.id = b.parent_id
                WHERE g.id = proposal.group_id AND g.state = 'active'
                  AND c.id = proposal.cbo_id AND c.state = 'active'
                  AND b.id = proposal.branch_id AND b.state = 'active'
                  AND f.state = 'active'
            ) THEN
                RAISE EXCEPTION 'Welfare use requires current exact organization scope' USING ERRCODE = '23514';
            END IF;
            SELECT terms_sha256 INTO residual_digest FROM uvse_finance_welfare_residual_terms
            WHERE proposal_id = proposal.id AND evidence.kind = 'residual_beneficiary';
            IF (evidence.kind = 'payout' AND (fund.closed_at IS NOT NULL OR clock_timestamp() >= proposal.closes_at))
                OR (evidence.kind = 'residual_beneficiary' AND (fund.closed_at IS NULL OR residual_digest IS NULL))
            THEN
                RAISE EXCEPTION 'Welfare use is outside disclosed fund lifecycle' USING ERRCODE = '23514';
            END IF;
            IF requires_funds THEN
                IF NOT uvse_welfare_use_authority(
                    evidence.requester_assignment_id, evidence.requester_id,
                    proposal.group_id, 'group', 'group_leader'
                ) OR NOT EXISTS (
                    SELECT 1 FROM uvse_membership member
                    JOIN uvse_identity identity ON identity.id = member.user_id
                    WHERE member.id = proposal.beneficiary_membership_id
                      AND identity.id = proposal.beneficiary_id AND identity.status = 'active'
                      AND identity.activated_at <= clock_timestamp()
                      AND member.group_id = proposal.group_id AND member.cbo_id = proposal.cbo_id
                      AND member.state = 'active' AND member.starts_at <= clock_timestamp()
                      AND (member.expires_at IS NULL OR member.expires_at > clock_timestamp())
                ) THEN
                    RAISE EXCEPTION 'Welfare use requires a current requester and beneficiary' USING ERRCODE = '23514';
                END IF;
                {capacity}
                    RAISE EXCEPTION 'Welfare use exceeds disclosed available custody' USING ERRCODE = '23514';
                END IF;
            END IF;

            IF audit.resource_type <> 'finance_welfare_use_case' OR audit.resource_id IS DISTINCT FROM evidence.id
                OR audit.outcome <> 'success' OR audit.actor_type <> 'user'
                OR audit.details ->> 'terms_sha256' IS DISTINCT FROM 'sha256:' || evidence.case_sha256
            THEN
                RAISE EXCEPTION 'Welfare use requires an exact immutable audit' USING ERRCODE = '23514';
            END IF;
            IF NOT deciding THEN
                IF evidence.case_sha256 IS DISTINCT FROM uvse_welfare_use_digest(ARRAY[
                    'uvse.welfare.use.v1', proposal.id::text, proposal.terms_sha256, coalesce(residual_digest, ''),
                    evidence.requester_id::text, evidence.requester_assignment_id::text, evidence.kind,
                    evidence.amount_minor::text, evidence.evidence_id::text, evidence.evidence_sha256
                ]) OR evidence.requested_at > clock_timestamp()
                    OR audit.action <> 'finance.welfare.use.requested'
                    OR audit.actor_id IS DISTINCT FROM evidence.requester_id
                    OR audit.scope_id IS DISTINCT FROM proposal.group_id
                    OR audit.details ->> 'assignment_id' IS DISTINCT FROM evidence.requester_assignment_id::text
                THEN
                    RAISE EXCEPTION 'Welfare reservation must match exact terms and requester'
                        USING ERRCODE = '23514';
                END IF;
                RETURN NEW;
            END IF;

            scope_id := CASE NEW.side WHEN 'cbo' THEN proposal.cbo_id ELSE proposal.branch_id END;
            IF audit.action <> 'finance.welfare.use.decided' OR audit.actor_id IS DISTINCT FROM NEW.reviewer_id
                OR audit.scope_id IS DISTINCT FROM scope_id
                OR audit.details ->> 'assignment_id' IS DISTINCT FROM NEW.reviewer_assignment_id::text
                OR audit.details ->> 'state' IS DISTINCT FROM NEW.decision
                OR audit.details ->> 'purpose' IS DISTINCT FROM NEW.side
                OR NEW.case_sha256 IS DISTINCT FROM evidence.case_sha256
                OR NEW.decided_at > clock_timestamp() OR NEW.decided_at < evidence.requested_at
                OR NOT uvse_welfare_use_authority(
                    NEW.reviewer_assignment_id, NEW.reviewer_id, scope_id, NEW.side, NEW.side || '_admin'
                ) OR uvse_welfare_use_same_person(NEW.reviewer_id, evidence.requester_id)
                OR uvse_welfare_use_same_person(NEW.reviewer_id, proposal.proposer_id)
                OR uvse_welfare_use_same_person(NEW.reviewer_id, proposal.beneficiary_id)
            THEN
                RAISE EXCEPTION 'Welfare decision requires independent exact scoped authority'
                    USING ERRCODE = '23514';
            END IF;
            SELECT * INTO previous FROM uvse_finance_welfare_use_decision WHERE case_id = evidence.id;
            IF FOUND AND (
                previous.side = NEW.side OR previous.decision = 'declined'
                OR uvse_welfare_use_same_person(NEW.reviewer_id, previous.reviewer_id)
                OR (NEW.decision = 'approved' AND (
                    uvse_welfare_use_same_person(previous.reviewer_id, evidence.requester_id)
                    OR uvse_welfare_use_same_person(previous.reviewer_id, proposal.proposer_id)
                    OR uvse_welfare_use_same_person(previous.reviewer_id, proposal.beneficiary_id)
                    OR NOT uvse_welfare_use_authority(
                        previous.reviewer_assignment_id, previous.reviewer_id,
                        CASE previous.side WHEN 'cbo' THEN proposal.cbo_id ELSE proposal.branch_id END,
                        previous.side, previous.side || '_admin'
                    )
                ))
            ) THEN
                RAISE EXCEPTION 'Welfare decisions must retain current independent dual approval'
                    USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;
        """
    )
