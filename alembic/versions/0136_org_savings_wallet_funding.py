"""Reserve and independently approve same-organization savings wallet movements."""

from collections.abc import Sequence
from uuid import UUID

import sqlalchemy as sa

from alembic import op

revision: str = "0136_org_savings_wallet_funding"
down_revision: str | None = "0134_org_savings_member_funding"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_REQUEST = "uvse_finance_org_savings_wallet_movement"
_DECISION = "uvse_finance_org_savings_wallet_movement_decision"
_SOURCE = "finance.savings.organization.wallet_funded"
_WITHDRAWAL = "finance.savings.organization.wallet_withdrawn"
_AUDIT = "finance_org_savings_wallet_movement"
_HOLD = "uvse_finance_hold"
_BALANCE = "uvse_finance_wallet_balance"
_HOLD_SOURCE = "finance.savings.organization.funding"


def _fk(name: str, target: str, *, nullable: bool = False) -> sa.Column[UUID]:
    return sa.Column(name, sa.Uuid(), sa.ForeignKey(target, ondelete="RESTRICT"), nullable=nullable)


def upgrade() -> None:
    op.create_table(
        _REQUEST,
        sa.Column("id", sa.Uuid(), primary_key=True),
        _fk("organization_id", "uvse_organization.id"),
        sa.Column("organization_kind", sa.String(16), nullable=False),
        sa.Column("movement", sa.String(16), nullable=False),
        _fk("wallet_id", "uvse_finance_wallet.id"),
        _fk("wallet_ledger_id", "uvse_finance_account.id"),
        _fk("savings_account_id", "uvse_finance_savings_account.id"),
        _fk("savings_ledger_id", "uvse_finance_account.id"),
        _fk("requester_id", "uvse_identity.id"),
        _fk("membership_id", "uvse_membership.id"),
        _fk("appointment_id", "uvse_executive_appointment.id"),
        sa.Column("amount_minor", sa.BigInteger(), nullable=False),
        _fk("approval_policy_id", "uvse_finance_approval_policy.id"),
        _fk("debit_limit_policy_id", "uvse_finance_debit_limit_policy.id", nullable=True),
        sa.Column("required_approvals", sa.Integer(), nullable=False),
        sa.Column("terms_sha256", sa.String(64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        _fk("hold_id", "uvse_finance_hold.id", nullable=True),
        _fk("request_audit_id", "uvse_audit_record.id"),
        sa.Column("state", sa.String(16), nullable=False),
        _fk("final_audit_id", "uvse_audit_record.id", nullable=True),
        _fk("journal_id", "uvse_finance_journal_batch.id", nullable=True),
        sa.Column("finalized_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint("organization_kind IN ('group','cbo')", name="scope"),
        sa.CheckConstraint(
            "(movement = 'funding' AND hold_id IS NOT NULL) OR "
            "(movement = 'withdrawal' AND hold_id IS NULL AND debit_limit_policy_id IS NULL)",
            name="movement",
        ),
        sa.CheckConstraint("amount_minor > 0", name="amount"),
        sa.CheckConstraint("required_approvals BETWEEN 1 AND 11", name="approval_count"),
        sa.CheckConstraint("terms_sha256 ~ '^[a-f0-9]{64}$'", name="terms_digest"),
        sa.CheckConstraint("expires_at > created_at", name="expiry"),
        sa.CheckConstraint(
            "(state = 'pending' AND final_audit_id IS NULL AND finalized_at IS NULL AND journal_id IS NULL) OR "
            "(state = 'posted' AND final_audit_id IS NOT NULL AND finalized_at IS NOT NULL AND journal_id IS NOT NULL) OR "
            "(state IN ('declined','cancelled','expired') AND final_audit_id IS NOT NULL AND finalized_at IS NOT NULL AND journal_id IS NULL)",
            name="state",
        ),
        sa.UniqueConstraint("hold_id", name="uq_org_savings_wallet_funding_hold"),
        sa.UniqueConstraint("request_audit_id", name="uq_org_savings_wallet_funding_request_audit"),
        sa.UniqueConstraint("final_audit_id", name="uq_org_savings_wallet_funding_final_audit"),
        sa.UniqueConstraint("journal_id", name="uq_org_savings_wallet_funding_journal"),
    )
    op.create_index(
        "ix_org_savings_wallet_funding_scope", _REQUEST, ["organization_id", "state", "id"]
    )
    op.create_index("ix_org_savings_wallet_funding_due", _REQUEST, ["state", "expires_at"])
    op.create_index(
        "ix_org_savings_wallet_custody", _REQUEST, ["savings_account_id", "state", "movement"]
    )
    op.create_index(
        "ix_org_savings_wallet_funding_usage",
        _REQUEST,
        ["wallet_id", "state", "finalized_at"],
    )
    op.create_table(
        _DECISION,
        sa.Column("id", sa.Uuid(), primary_key=True),
        _fk("request_id", f"{_REQUEST}.id"),
        _fk("reviewer_id", "uvse_identity.id"),
        _fk("assignment_id", "uvse_admin_assignment.id"),
        sa.Column("decision", sa.String(16), nullable=False),
        sa.Column("reason", sa.String(240), nullable=True),
        _fk("audit_id", "uvse_audit_record.id"),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("decision IN ('approved','declined')", name="decision"),
        sa.CheckConstraint(
            "decision = 'approved' OR (reason IS NOT NULL AND length(btrim(reason)) > 0)",
            name="decline_reason",
        ),
        sa.UniqueConstraint(
            "request_id", "reviewer_id", name="uq_org_savings_wallet_funding_reviewer"
        ),
        sa.UniqueConstraint("audit_id", name="uq_org_savings_wallet_funding_decision_audit"),
    )
    op.execute(
        f"""
        CREATE FUNCTION uvse_org_savings_wallet_funding_terms(funding {_REQUEST})
        RETURNS text LANGUAGE sql IMMUTABLE STRICT AS $$
            SELECT encode(sha256(decode(array_to_string(
                ARRAY(SELECT encode(convert_to(part, 'UTF8'), 'hex') FROM unnest(ARRAY[
                    'uvse.org.savings.wallet-funding.v1', funding.id::text, funding.organization_id::text,
                    funding.organization_kind, funding.movement, funding.wallet_id::text, funding.wallet_ledger_id::text,
                    funding.savings_account_id::text, funding.savings_ledger_id::text, funding.requester_id::text,
                    funding.membership_id::text, funding.appointment_id::text, funding.amount_minor::text,
                    funding.approval_policy_id::text, coalesce(funding.debit_limit_policy_id::text, ''),
                    funding.required_approvals::text, coalesce(funding.hold_id::text, '')
                ]) part), '00'
            ), 'hex')), 'hex')
        $$;

        CREATE FUNCTION uvse_org_savings_wallet_funding_accounts(funding {_REQUEST})
        RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT EXISTS (
                SELECT 1 FROM uvse_finance_wallet wallet
                JOIN uvse_finance_account source ON source.id = wallet.ledger_account_id
                JOIN uvse_finance_savings_account target ON target.id = funding.savings_account_id
                JOIN uvse_finance_account savings ON savings.id = target.ledger_account_id
                JOIN uvse_organization owner ON owner.id = wallet.organization_id
                JOIN uvse_organization cbo ON cbo.id = CASE owner.kind
                    WHEN 'group' THEN owner.parent_id ELSE owner.id END
                JOIN uvse_organization branch ON branch.id = cbo.parent_id
                JOIN uvse_organization foundation ON foundation.id = branch.parent_id
                WHERE wallet.id = funding.wallet_id AND wallet.organization_id = funding.organization_id
                  AND wallet.organization_kind = funding.organization_kind AND wallet.identity_id IS NULL
                  AND owner.kind = funding.organization_kind AND owner.state = 'active'
                  AND cbo.kind = 'cbo' AND cbo.state = 'active'
                  AND branch.kind = 'branch' AND branch.state = 'active'
                  AND foundation.kind = 'foundation' AND foundation.state = 'active'
                  AND wallet.state = 'active' AND wallet.currency = 'KES' AND wallet.purpose = 'general'
                  AND source.id = funding.wallet_ledger_id
                  AND source.code = concat_ws(chr(58), 'wallet', 'organization', funding.organization_id::text, 'general')
                  AND source.account_type = 'liability' AND source.normal_side = 'credit'
                  AND source.currency = 'KES' AND source.state = 'active'
                  AND target.owner_type = 'organization' AND target.owner_identity_id IS NULL
                  AND target.owner_organization_id = funding.organization_id
                  AND target.owner_organization_kind = funding.organization_kind
                  AND target.currency = 'KES' AND target.state = 'active'
                  AND savings.id = funding.savings_ledger_id AND savings.id <> source.id
                  AND savings.currency = 'KES' AND savings.state = 'active'
                  AND savings.account_type = 'liability' AND savings.normal_side = 'credit'
                  AND (
                    (funding.organization_kind = 'group' AND target.purpose = 'group_savings'
                     AND savings.code = 'finance:savings:group_savings:' || funding.organization_id::text)
                    OR
                    (funding.organization_kind = 'cbo' AND target.purpose = 'cbo_savings'
                     AND savings.code = 'finance:mgr:savings:' || funding.organization_id::text)
                  )
                  AND NOT EXISTS (
                      SELECT 1 FROM uvse_finance_wallet impersonator WHERE impersonator.ledger_account_id = savings.id
                  )
            )
        $$;

        CREATE FUNCTION uvse_org_savings_wallet_funding_executive(funding {_REQUEST}, at_time timestamptz)
        RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT EXISTS (
                SELECT 1 FROM uvse_executive_appointment appointment
                WHERE appointment.id = funding.appointment_id AND appointment.state = 'active'
                  AND appointment.member_user_id = funding.requester_id
                  AND appointment.membership_id = funding.membership_id
                  AND appointment.organization_id = funding.organization_id
                  AND appointment.organization_kind = funding.organization_kind
                  AND appointment.appointed_at <= at_time
                  AND appointment.office IN ('chairperson', 'secretary', 'treasurer')
                  AND uvse_collective_goal_member(
                      funding.membership_id, funding.requester_id,
                      funding.organization_id, funding.organization_kind, at_time, false
                  )
            )
        $$;

        CREATE FUNCTION uvse_org_savings_wallet_funding_policy(funding {_REQUEST}, at_time timestamptz)
        RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT EXISTS (
                SELECT 1 FROM uvse_finance_approval_policy policy WHERE policy.id = funding.approval_policy_id
                  AND policy.id = (
                    SELECT current.id FROM uvse_finance_approval_policy current
                    WHERE current.policy_key = 'finance.organization.source_approval'
                      AND current.state = 'published' AND current.effective_at <= at_time
                    ORDER BY current.version DESC LIMIT 1
                  )
                  AND funding.expires_at = funding.created_at + make_interval(secs => policy.approval_ttl_seconds)
                  AND funding.required_approvals = 1 + coalesce((
                      SELECT max(tier.additional_approvals) FROM uvse_finance_approval_tier tier
                      WHERE tier.policy_id = policy.id AND tier.minimum_amount_minor <= funding.amount_minor
                  ), 0)
                  AND (
                      funding.movement = 'withdrawal' OR funding.debit_limit_policy_id IS NOT DISTINCT FROM (
                          SELECT debit.id FROM uvse_finance_debit_limit_policy debit
                          WHERE debit.published_at IS NOT NULL ORDER BY debit.version DESC LIMIT 1
                      )
                  )
            )
        $$;

        CREATE FUNCTION uvse_org_savings_funding_live_reviewer(
            decision {_DECISION}, funding {_REQUEST}, at_time timestamptz
        ) RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT NOT uvse_collective_goal_same_person(decision.reviewer_id, funding.requester_id)
              AND EXISTS (
                SELECT 1 FROM uvse_admin_assignment grant_row
                JOIN uvse_identity reviewer ON reviewer.id = grant_row.user_id
                JOIN uvse_organization owner ON owner.id = grant_row.organization_id
                WHERE grant_row.id = decision.assignment_id AND reviewer.id = decision.reviewer_id
                  AND reviewer.status = 'active' AND reviewer.activated_at <= at_time
                  AND owner.id = funding.organization_id AND owner.kind = funding.organization_kind
                  AND owner.state = 'active' AND grant_row.scope_kind = owner.kind
                  AND grant_row.role = CASE owner.kind WHEN 'group' THEN 'group_leader' ELSE 'cbo_admin' END
                  AND grant_row.state = 'active' AND grant_row.starts_at <= at_time
                  AND (grant_row.expires_at IS NULL OR grant_row.expires_at > at_time)
              )
        $$;

        CREATE FUNCTION uvse_org_savings_wallet_exact_journal(funding {_REQUEST})
        RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT EXISTS (
                SELECT 1 FROM uvse_finance_journal_batch batch
                JOIN uvse_finance_journal_entry source ON source.journal_batch_id = batch.id
                JOIN uvse_finance_journal_entry savings ON savings.journal_batch_id = batch.id
                WHERE batch.id = funding.journal_id AND batch.source_type =
                    CASE funding.movement WHEN 'funding' THEN '{_SOURCE}' ELSE '{_WITHDRAWAL}' END
                  AND batch.source_id = funding.id AND batch.audit_record_id = funding.final_audit_id
                  AND batch.posted_at = funding.finalized_at AND batch.state = 'posted'
                  AND source.direction = 'debit' AND savings.direction = 'credit'
                  AND source.account_id = CASE funding.movement WHEN 'funding' THEN funding.wallet_ledger_id ELSE funding.savings_ledger_id END
                  AND savings.account_id = CASE funding.movement WHEN 'funding' THEN funding.savings_ledger_id ELSE funding.wallet_ledger_id END
                  AND source.amount_minor = funding.amount_minor AND savings.amount_minor = funding.amount_minor
                  AND (SELECT count(*) FROM uvse_finance_journal_entry line WHERE line.journal_batch_id = batch.id) = 2
            )
        $$;


        -- Member and wallet credits form the ordinary balance. Every other credit is protected.
        -- A confirmed MGR inverse reduces protected custody only. Unknown debits quarantine the account.
        CREATE FUNCTION uvse_org_savings_withdrawal_capacity(
            savings_ref uuid, excluding_request uuid, ignoring_journal uuid
        ) RETURNS numeric LANGUAGE sql STABLE AS $$
            WITH custody AS (
                SELECT id, owner_organization_id, owner_organization_kind, ledger_account_id
                FROM uvse_finance_savings_account WHERE id = savings_ref
            ),
            booked AS (
                SELECT
                    coalesce(sum(line.amount_minor) FILTER (WHERE line.direction = 'credit'), 0) AS credits,
                    coalesce(sum(line.amount_minor) FILTER (WHERE line.direction = 'debit'), 0) AS debits
                FROM custody
                JOIN uvse_finance_journal_entry line ON line.account_id = custody.ledger_account_id
                WHERE line.journal_batch_id IS DISTINCT FROM ignoring_journal
            ),
            member_evidence AS (
                SELECT receipt.amount_minor,
                    receipt.organization_id = custody.owner_organization_id
                    AND EXISTS (
                        SELECT 1 FROM uvse_finance_journal_batch journal
                        JOIN uvse_audit_record audit ON audit.id = receipt.audit_id
                        JOIN uvse_finance_journal_entry source ON source.journal_batch_id = journal.id
                        JOIN uvse_finance_account payer ON payer.id = source.account_id
                        JOIN uvse_finance_journal_entry destination ON destination.journal_batch_id = journal.id
                        WHERE journal.id = receipt.journal_batch_id
                          AND journal.source_type = 'finance.savings.organization.member_funded'
                          AND journal.source_id = receipt.id AND journal.state = 'posted'
                          AND journal.posted_at = receipt.posted_at AND journal.audit_record_id = audit.id
                          AND audit.action = journal.source_type AND audit.outcome = 'success'
                          AND audit.actor_type = 'user' AND audit.actor_id = receipt.payer_id
                          AND audit.resource_type = 'finance_organization_savings_member_contribution'
                          AND audit.resource_id = receipt.id AND audit.scope_id = receipt.organization_id
                          AND audit.details->'amount_minor' = to_jsonb(receipt.amount_minor)
                          AND audit.details->>'source_wallet_id' = receipt.source_wallet_id::text
                          AND audit.details->>'terms_sha256' = 'sha256:' || receipt.disclosure_sha256
                          AND payer.code = concat_ws(chr(58), 'wallet', 'identity', receipt.payer_id::text, 'personal')
                          AND payer.account_type = 'liability' AND payer.normal_side = 'credit' AND payer.currency = 'KES'
                          AND source.direction = 'debit' AND source.amount_minor = receipt.amount_minor
                          AND destination.account_id = custody.ledger_account_id AND destination.direction = 'credit'
                          AND destination.amount_minor = receipt.amount_minor
                          AND (SELECT count(*) FROM uvse_finance_journal_entry
                               WHERE journal_batch_id = journal.id) = 2
                    ) AS valid
                FROM custody
                JOIN uvse_finance_organization_savings_member_funding receipt ON receipt.savings_account_id = custody.id
            ),
            member_credits AS (
                SELECT coalesce(sum(amount_minor), 0) AS total,
                       count(*) FILTER (WHERE valid IS DISTINCT FROM true) AS invalid
                FROM member_evidence
            ),
            owned AS (
                SELECT coalesce(sum(move.amount_minor) FILTER (WHERE move.movement = 'funding'), 0) AS funded,
                       coalesce(sum(move.amount_minor) FILTER (WHERE move.movement = 'withdrawal'), 0) AS withdrawn,
                       count(*) FILTER (WHERE move.organization_id <> custody.owner_organization_id
                          OR move.organization_kind <> custody.owner_organization_kind
                          OR move.savings_ledger_id <> custody.ledger_account_id
                          OR NOT uvse_org_savings_wallet_exact_journal(move)) AS invalid
                FROM custody
                JOIN {_REQUEST} move ON move.savings_account_id = custody.id AND move.state = 'posted'
            ),
            mgr_inverses AS (
                SELECT coalesce(sum(original.cbo_savings_minor), 0) AS total
                FROM custody
                JOIN uvse_finance_merry_go_round_obligation_allocation original
                    ON original.cbo_savings_account_id = custody.ledger_account_id
                   AND original.cbo_organization_id = custody.owner_organization_id
                JOIN uvse_finance_mgr_allocation_reversal inverse ON inverse.allocation_id = original.id
                JOIN uvse_finance_mgr_reversal_case reversal ON reversal.id = inverse.case_id
                JOIN uvse_finance_journal_batch journal ON journal.id = inverse.journal_batch_id
                JOIN uvse_finance_journal_batch allocation ON allocation.id = original.journal_batch_id
                WHERE custody.owner_organization_kind = 'cbo'
                  AND journal.id IS DISTINCT FROM ignoring_journal
                  AND reversal.state = 'posted' AND reversal.cycle_id = original.cycle_id
                  AND journal.state = 'posted' AND journal.source_type = 'finance.contribution.merry_go_round_reversal'
                  AND journal.source_id = original.id AND journal.audit_record_id = reversal.posted_audit_id
                  AND allocation.state = 'posted' AND allocation.source_type = 'finance.contribution.merry_go_round_allocation'
                  AND allocation.source_id = original.id AND allocation.audit_record_id = original.audit_record_id
                  AND (SELECT count(*) FROM uvse_finance_journal_entry WHERE journal_batch_id = allocation.id) = 4
                  AND (SELECT count(*) FROM uvse_finance_journal_entry WHERE journal_batch_id = journal.id) = 4
                  AND (SELECT count(*) FROM uvse_finance_journal_entry WHERE journal_batch_id = allocation.id
                       AND account_id = custody.ledger_account_id AND direction = 'credit'
                       AND amount_minor = original.cbo_savings_minor) = 1
                  AND (SELECT count(*) FROM uvse_finance_journal_entry WHERE journal_batch_id = allocation.id
                       AND account_id = custody.ledger_account_id) = 1
                  AND NOT EXISTS (
                      (SELECT account_id, direction, amount_minor FROM uvse_finance_journal_entry
                       WHERE journal_batch_id = journal.id)
                      EXCEPT ALL
                      (SELECT account_id, CASE direction WHEN 'debit' THEN 'credit' ELSE 'debit' END, amount_minor
                       FROM uvse_finance_journal_entry WHERE journal_batch_id = allocation.id)
                  )
            ),
            reserved AS (
                SELECT coalesce(sum(amount_minor), 0) AS total FROM {_REQUEST}
                WHERE savings_account_id = savings_ref AND movement = 'withdrawal'
                  AND state = 'pending' AND id IS DISTINCT FROM excluding_request
            )
            SELECT greatest(0, least(
                member_credits.total + owned.funded - owned.withdrawn, booked.credits - booked.debits
            ) - reserved.total)
            FROM custody CROSS JOIN booked CROSS JOIN member_credits CROSS JOIN owned
                CROSS JOIN mgr_inverses CROSS JOIN reserved
            WHERE member_credits.invalid = 0 AND owned.invalid = 0
              AND booked.debits = owned.withdrawn + mgr_inverses.total
              AND member_credits.total + owned.funded >= owned.withdrawn
              AND booked.credits >= member_credits.total + owned.funded + mgr_inverses.total
              AND booked.credits - booked.debits BETWEEN 0 AND 9223372036854775807
        $$;
        """
    )
    op.execute(
        f"""
        CREATE FUNCTION uvse_guard_org_savings_wallet_funding() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE
            checked_at timestamptz := clock_timestamp();
            audit uvse_audit_record%ROWTYPE;
            hold uvse_finance_hold%ROWTYPE;
        BEGIN
            IF TG_OP NOT IN ('INSERT','UPDATE') THEN
                RAISE EXCEPTION 'Organization savings funding history is retained' USING ERRCODE = '23514';
            END IF;
            IF current_setting('transaction_isolation') NOT IN ('read committed', 'read uncommitted') THEN
                RAISE EXCEPTION 'Organization savings funding requires current wallet visibility' USING ERRCODE = '23514';
            END IF;
            IF NEW.movement = 'funding' THEN
                SELECT * INTO hold FROM uvse_finance_hold WHERE id = NEW.hold_id FOR SHARE;
                IF hold.source_type IS DISTINCT FROM '{_HOLD_SOURCE}'
                    OR hold.source_id IS DISTINCT FROM NEW.id OR hold.wallet_id IS DISTINCT FROM NEW.wallet_id
                    OR hold.amount_minor IS DISTINCT FROM NEW.amount_minor OR hold.expires_at IS DISTINCT FROM NEW.expires_at
                THEN
                    RAISE EXCEPTION 'Organization savings funding requires its exact wallet hold' USING ERRCODE = '23514';
                END IF;
            ELSIF TG_OP = 'INSERT' OR NEW.state = 'posted' THEN
                PERFORM id FROM uvse_finance_account
                WHERE id IN (NEW.wallet_ledger_id, NEW.savings_ledger_id) ORDER BY id FOR UPDATE;
                IF coalesce(uvse_org_savings_withdrawal_capacity(
                    NEW.savings_account_id, NEW.id, NEW.journal_id
                ), -1) < NEW.amount_minor THEN
                    RAISE EXCEPTION 'Organization savings withdrawal requires proven unencumbered ordinary credits'
                        USING ERRCODE = '23514';
                END IF;
            END IF;
            checked_at := clock_timestamp();
            IF TG_OP = 'INSERT' THEN
                IF NEW.state <> 'pending' OR (NEW.movement = 'funding' AND hold.state <> 'active')
                    OR NEW.created_at > checked_at OR NEW.expires_at <= checked_at
                    OR NEW.terms_sha256 IS DISTINCT FROM uvse_org_savings_wallet_funding_terms(NEW)
                    OR NOT uvse_org_savings_wallet_funding_policy(NEW, checked_at)
                    OR NOT uvse_org_savings_wallet_funding_accounts(NEW)
                    OR NOT uvse_org_savings_wallet_funding_executive(NEW, checked_at)
                    OR NOT EXISTS (
                        SELECT 1 FROM uvse_audit_record request_audit WHERE request_audit.id = NEW.request_audit_id
                          AND request_audit.action = 'finance.savings.organization.wallet_movement_requested'
                          AND request_audit.actor_type = 'user' AND request_audit.actor_id = NEW.requester_id
                          AND request_audit.resource_type = '{_AUDIT}' AND request_audit.resource_id = NEW.id
                          AND request_audit.scope_id = NEW.organization_id AND request_audit.outcome = 'success'
                          AND request_audit.details->>'terms_sha256' = 'sha256:' || NEW.terms_sha256
                          AND request_audit.details->>'state' = 'pending'
                          AND request_audit.details->'amount_minor' = to_jsonb(NEW.amount_minor)
                    )
                THEN
                    RAISE EXCEPTION 'Organization savings funding requires exact authority, policy and terms' USING ERRCODE = '23514';
                END IF;
                RETURN NEW;
            END IF;

            IF OLD.state <> 'pending' OR NEW.state = 'pending'
                OR (to_jsonb(OLD) - ARRAY['state','finalized_at','journal_id','final_audit_id'])
                  IS DISTINCT FROM (to_jsonb(NEW) - ARRAY['state','finalized_at','journal_id','final_audit_id'])
                OR NEW.finalized_at NOT BETWEEN NEW.created_at AND checked_at
            THEN
                RAISE EXCEPTION 'Organization savings funding terms and final history are immutable' USING ERRCODE = '23514';
            END IF;
            SELECT * INTO audit FROM uvse_audit_record WHERE id = NEW.final_audit_id;
            IF audit.resource_type IS DISTINCT FROM '{_AUDIT}' OR audit.resource_id IS DISTINCT FROM NEW.id
                OR audit.scope_id IS DISTINCT FROM NEW.organization_id OR audit.outcome IS DISTINCT FROM 'success'
                OR audit.details->>'terms_sha256' IS DISTINCT FROM 'sha256:' || NEW.terms_sha256
                OR audit.details->>'state' IS DISTINCT FROM NEW.state
            THEN
                RAISE EXCEPTION 'Organization savings funding requires exact final audit evidence' USING ERRCODE = '23514';
            END IF;
            IF NEW.state <> 'posted' THEN
                IF audit.action <> 'finance.savings.organization.wallet_movement_ended'
                    OR (NEW.state = 'expired' AND (
                        (NEW.movement = 'funding' AND hold.state <> 'expired') OR checked_at < NEW.expires_at
                    ))
                    OR (NEW.movement = 'funding' AND NEW.state IN ('cancelled', 'declined') AND hold.state <> 'released')
                    OR (NEW.state = 'cancelled' AND audit.actor_id IS DISTINCT FROM NEW.requester_id)
                    OR (NEW.state = 'declined' AND NOT EXISTS (
                        SELECT 1 FROM {_DECISION} veto WHERE veto.request_id = NEW.id
                          AND veto.decision = 'declined' AND veto.reviewer_id = audit.actor_id
                    ))
                THEN
                    RAISE EXCEPTION 'Organization savings funding termination requires release and exact authority'
                        USING ERRCODE = '23514';
                END IF;
                RETURN NEW;
            END IF;

            IF (NEW.movement = 'funding' AND hold.state <> 'consumed') OR checked_at >= NEW.expires_at
                OR NOT uvse_org_savings_wallet_funding_policy(NEW, checked_at)
                OR NOT uvse_org_savings_wallet_funding_accounts(NEW)
                OR NOT uvse_org_savings_wallet_funding_executive(NEW, checked_at)
                OR NOT uvse_org_savings_wallet_exact_journal(NEW)
                OR (NEW.movement = 'funding' AND NOT (
                    SELECT coalesce(sum(CASE WHEN line.direction = 'credit' THEN line.amount_minor ELSE -line.amount_minor END), 0)
                    FROM uvse_finance_journal_entry line WHERE line.account_id = NEW.savings_ledger_id
                ) BETWEEN NEW.amount_minor AND 9223372036854775807)
                OR audit.action <> (CASE NEW.movement WHEN 'funding' THEN '{_SOURCE}' ELSE '{_WITHDRAWAL}' END)
                OR audit.actor_type <> 'user'
                OR audit.details->'amount_minor' IS DISTINCT FROM to_jsonb(NEW.amount_minor)
                OR (SELECT count(*) FROM {_DECISION} decision
                    WHERE decision.request_id = NEW.id AND decision.decision = 'approved') <> NEW.required_approvals
                OR NOT EXISTS (
                    SELECT 1 FROM {_DECISION} decision WHERE decision.request_id = NEW.id
                      AND decision.decision = 'approved' AND decision.reviewer_id = audit.actor_id
                ) OR EXISTS (
                    SELECT 1 FROM {_DECISION} prior_vote WHERE prior_vote.request_id = NEW.id
                      AND (prior_vote.decision <> 'approved' OR NOT uvse_org_savings_funding_live_reviewer(prior_vote, NEW, checked_at))
                ) OR EXISTS (
                    SELECT 1 FROM {_DECISION} a JOIN {_DECISION} b ON a.request_id = b.request_id AND a.id < b.id
                    WHERE a.request_id = NEW.id AND uvse_collective_goal_same_person(a.reviewer_id, b.reviewer_id)
                )
            THEN
                RAISE EXCEPTION 'Organization savings funding requires independent approvals and exact savings journal'
                    USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;

        CREATE FUNCTION uvse_guard_org_savings_wallet_funding_decision() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE
            funding {_REQUEST}%ROWTYPE;
            checked_at timestamptz;
        BEGIN
            IF TG_OP <> 'INSERT' THEN
                RAISE EXCEPTION 'Organization savings funding decisions are immutable' USING ERRCODE = '23514';
            END IF;
            IF current_setting('transaction_isolation') NOT IN ('read committed', 'read uncommitted') THEN
                RAISE EXCEPTION 'Organization savings funding requires current approval visibility' USING ERRCODE = '23514';
            END IF;
            SELECT * INTO funding FROM {_REQUEST} WHERE id = NEW.request_id FOR UPDATE;
            checked_at := clock_timestamp();
            IF funding.state IS DISTINCT FROM 'pending' OR checked_at >= funding.expires_at
                OR NEW.decided_at NOT BETWEEN funding.created_at AND checked_at
                OR NOT uvse_org_savings_funding_live_reviewer(NEW, funding, checked_at)
                OR EXISTS (
                    SELECT 1 FROM {_DECISION} prior WHERE prior.request_id = funding.id
                      AND uvse_collective_goal_same_person(prior.reviewer_id, NEW.reviewer_id)
                )
                OR NOT EXISTS (
                    SELECT 1 FROM uvse_audit_record audit WHERE audit.id = NEW.audit_id
                      AND audit.action = 'finance.savings.organization.wallet_movement_reviewed'
                      AND audit.actor_type = 'user' AND audit.actor_id = NEW.reviewer_id
                      AND audit.resource_type = '{_AUDIT}' AND audit.resource_id = funding.id
                      AND audit.scope_id = funding.organization_id AND audit.outcome = 'success'
                      AND audit.details->>'terms_sha256' = 'sha256:' || funding.terms_sha256
                      AND audit.details->>'assignment_id' = NEW.assignment_id::text
                      AND audit.details->>'state' = NEW.decision
                )
            THEN
                RAISE EXCEPTION 'Organization savings funding requires exact independent financial review'
                    USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;

        CREATE FUNCTION uvse_guard_org_savings_wallet_funding_journal() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE
            batch uvse_finance_journal_batch%ROWTYPE;
        BEGIN
            IF TG_TABLE_NAME = 'uvse_finance_journal_batch' THEN
                batch := NEW;
            ELSE
                SELECT * INTO STRICT batch FROM uvse_finance_journal_batch WHERE id = NEW.journal_batch_id;
            END IF;
            IF batch.source_type IN ('{_SOURCE}', '{_WITHDRAWAL}') AND NOT EXISTS (
                SELECT 1 FROM {_REQUEST} funding WHERE funding.journal_id = batch.id
                  AND funding.state = 'posted' AND uvse_org_savings_wallet_exact_journal(funding)
            ) THEN
                RAISE EXCEPTION 'Organization savings funding journal requires its exact two entries and receipt'
                    USING ERRCODE = '23514';
            END IF;
            RETURN NULL;
        END;
        $$;
        """
    )
    op.execute(
        f"""
        CREATE FUNCTION uvse_guard_org_savings_wallet_decision_final() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE
            move {_REQUEST}%ROWTYPE;
        BEGIN
            SELECT * INTO STRICT move FROM {_REQUEST} WHERE id = NEW.request_id;
            IF NEW.decision = 'declined' AND move.state <> 'declined' THEN
                RAISE EXCEPTION 'Organization savings decline requires the exact terminal request'
                    USING ERRCODE = '23514';
            END IF;
            IF NEW.decision = 'approved' AND (
                SELECT count(*) FROM {_DECISION} WHERE request_id = move.id AND decision = 'approved'
            ) >= move.required_approvals AND (
                move.state <> 'posted' OR NOT uvse_org_savings_wallet_exact_journal(move)
            ) THEN
                RAISE EXCEPTION 'Organization savings completed quorum requires the exact posting'
                    USING ERRCODE = '23514';
            END IF;
            RETURN NULL;
        END;
        $$;

        CREATE FUNCTION uvse_guard_org_savings_wallet_hold_shape() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP = 'DELETE' THEN
                IF OLD.source_type = '{_HOLD_SOURCE}' THEN
                    RAISE EXCEPTION 'Organization savings funding holds are retained' USING ERRCODE = '23514';
                END IF;
                RETURN OLD;
            END IF;
            IF (OLD.source_type = '{_HOLD_SOURCE}' OR NEW.source_type = '{_HOLD_SOURCE}') AND (
                (to_jsonb(OLD) - ARRAY['state','finalized_at']) IS DISTINCT FROM
                (to_jsonb(NEW) - ARRAY['state','finalized_at'])
                OR (OLD.state <> 'active' AND OLD IS DISTINCT FROM NEW)
            ) THEN
                RAISE EXCEPTION 'Organization savings funding hold evidence is immutable' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;

        CREATE FUNCTION uvse_require_org_savings_hold_projection(wallet_ref uuid) RETURNS void LANGUAGE plpgsql AS $$
        DECLARE
            projection bigint;
        BEGIN
            SELECT held_minor INTO projection FROM {_BALANCE} WHERE wallet_id = wallet_ref FOR SHARE NOWAIT;
            IF projection IS DISTINCT FROM (
                SELECT coalesce(sum(amount_minor), 0) FROM {_HOLD}
                WHERE wallet_id = wallet_ref AND state = 'active'
            ) THEN
                RAISE EXCEPTION 'Organization savings funding requires the exact held projection'
                    USING ERRCODE = '23514';
            END IF;
        END;
        $$;

        CREATE FUNCTION uvse_guard_org_savings_wallet_hold_final() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE
            move {_REQUEST}%ROWTYPE;
            hold_row {_HOLD}%ROWTYPE;
        BEGIN
            SELECT * INTO STRICT hold_row FROM {_HOLD} WHERE id = NEW.id;
            SELECT * INTO move FROM {_REQUEST} WHERE hold_id = hold_row.id;
            IF move.movement IS DISTINCT FROM 'funding'
                OR hold_row.source_id IS DISTINCT FROM move.id
                OR hold_row.wallet_id IS DISTINCT FROM move.wallet_id
                OR hold_row.amount_minor IS DISTINCT FROM move.amount_minor
                OR hold_row.expires_at IS DISTINCT FROM move.expires_at
                OR hold_row.state IS DISTINCT FROM (CASE move.state
                    WHEN 'pending' THEN 'active' WHEN 'posted' THEN 'consumed'
                    WHEN 'expired' THEN 'expired' ELSE 'released' END)
                OR (hold_row.state <> 'active' AND
                    NOT hold_row.finalized_at BETWEEN hold_row.created_at AND clock_timestamp())
                OR (hold_row.state = 'consumed' AND hold_row.finalized_at >= move.expires_at)
                OR (hold_row.state = 'expired' AND hold_row.finalized_at < move.expires_at)
            THEN
                RAISE EXCEPTION 'Organization savings funding hold requires the original exact request and state'
                    USING ERRCODE = '23514';
            END IF;
            PERFORM uvse_require_org_savings_hold_projection(hold_row.wallet_id);
            RETURN NULL;
        END;
        $$;

        CREATE FUNCTION uvse_guard_org_savings_wallet_balance_projection() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE
            wallet_ref uuid;
        BEGIN
            FOR wallet_ref IN
                SELECT DISTINCT wallet_id FROM (VALUES (OLD.wallet_id), (NEW.wallet_id)) wallets(wallet_id)
                WHERE EXISTS (
                    SELECT 1 FROM {_HOLD} hold WHERE hold.wallet_id = wallets.wallet_id
                        AND hold.source_type = '{_HOLD_SOURCE}'
                )
            LOOP
                PERFORM uvse_require_org_savings_hold_projection(wallet_ref);
            END LOOP;
            RETURN NULL;
        END;
        $$;
        """
    )
    op.execute(
        f"CREATE CONSTRAINT TRIGGER org_savings_wallet_decision_proof AFTER INSERT ON {_DECISION} "
        "DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION uvse_guard_org_savings_wallet_decision_final()"
    )
    op.execute(
        f"CREATE TRIGGER org_savings_wallet_hold_shape BEFORE UPDATE OR DELETE ON {_HOLD} "
        "FOR EACH ROW EXECUTE FUNCTION uvse_guard_org_savings_wallet_hold_shape()"
    )
    op.execute(
        f"CREATE CONSTRAINT TRIGGER org_savings_wallet_hold_proof AFTER INSERT OR UPDATE ON {_HOLD} "
        f"DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.source_type = '{_HOLD_SOURCE}') "
        "EXECUTE FUNCTION uvse_guard_org_savings_wallet_hold_final()"
    )
    op.execute(
        f"CREATE CONSTRAINT TRIGGER org_savings_wallet_projection_proof AFTER INSERT OR UPDATE OF "
        f"wallet_id, held_minor OR DELETE ON {_BALANCE} DEFERRABLE INITIALLY DEFERRED FOR EACH ROW "
        "EXECUTE FUNCTION uvse_guard_org_savings_wallet_balance_projection()"
    )
    for table, guard in (
        (_REQUEST, "uvse_guard_org_savings_wallet_funding"),
        (_DECISION, "uvse_guard_org_savings_wallet_funding_decision"),
    ):
        op.execute(
            f"CREATE TRIGGER {table}_guard BEFORE INSERT OR UPDATE OR DELETE ON {table} "
            f"FOR EACH ROW EXECUTE FUNCTION {guard}()"
        )
        op.execute(
            f"CREATE TRIGGER {table}_retain BEFORE TRUNCATE ON {table} "
            f"FOR EACH STATEMENT EXECUTE FUNCTION {guard}()"
        )
    op.execute(
        "CREATE CONSTRAINT TRIGGER org_savings_wallet_funding_batch_proof AFTER INSERT "
        "ON uvse_finance_journal_batch DEFERRABLE INITIALLY DEFERRED FOR EACH ROW "
        f"WHEN (NEW.source_type IN ('{_SOURCE}', '{_WITHDRAWAL}')) EXECUTE FUNCTION uvse_guard_org_savings_wallet_funding_journal()"
    )
    op.execute(
        "CREATE CONSTRAINT TRIGGER org_savings_wallet_funding_entry_proof AFTER INSERT "
        "ON uvse_finance_journal_entry DEFERRABLE INITIALLY DEFERRED FOR EACH ROW "
        "EXECUTE FUNCTION uvse_guard_org_savings_wallet_funding_journal()"
    )


def downgrade() -> None:
    op.execute(f"LOCK TABLE {_REQUEST} IN ACCESS EXCLUSIVE MODE")
    if op.get_bind().scalar(sa.text(f"SELECT EXISTS (SELECT 1 FROM {_REQUEST})")):
        raise RuntimeError("Organization savings funding history must be retained")
    for table, trigger, function in (
        (
            _BALANCE,
            "org_savings_wallet_projection_proof",
            "uvse_guard_org_savings_wallet_balance_projection",
        ),
        (_HOLD, "org_savings_wallet_hold_proof", "uvse_guard_org_savings_wallet_hold_final"),
        (_HOLD, "org_savings_wallet_hold_shape", "uvse_guard_org_savings_wallet_hold_shape"),
        (
            _DECISION,
            "org_savings_wallet_decision_proof",
            "uvse_guard_org_savings_wallet_decision_final",
        ),
    ):
        op.execute(f"DROP TRIGGER {trigger} ON {table}")
        op.execute(f"DROP FUNCTION {function}()")
    op.execute("DROP FUNCTION uvse_require_org_savings_hold_projection(uuid)")
    op.execute("DROP TRIGGER org_savings_wallet_funding_entry_proof ON uvse_finance_journal_entry")
    op.execute("DROP TRIGGER org_savings_wallet_funding_batch_proof ON uvse_finance_journal_batch")
    op.execute("DROP FUNCTION uvse_guard_org_savings_wallet_funding_journal()")
    for table, guard in (
        (_DECISION, "uvse_guard_org_savings_wallet_funding_decision"),
        (_REQUEST, "uvse_guard_org_savings_wallet_funding"),
    ):
        op.execute(f"DROP TRIGGER {table}_guard ON {table}")
        op.execute(f"DROP TRIGGER {table}_retain ON {table}")
        op.execute(f"DROP FUNCTION {guard}()")
    op.execute("DROP FUNCTION uvse_org_savings_withdrawal_capacity(uuid, uuid, uuid)")
    op.execute(f"DROP FUNCTION uvse_org_savings_wallet_exact_journal({_REQUEST})")
    op.execute(
        f"DROP FUNCTION uvse_org_savings_funding_live_reviewer({_DECISION}, {_REQUEST}, timestamptz)"
    )
    op.execute(f"DROP FUNCTION uvse_org_savings_wallet_funding_policy({_REQUEST}, timestamptz)")
    op.execute(f"DROP FUNCTION uvse_org_savings_wallet_funding_executive({_REQUEST}, timestamptz)")
    op.execute(f"DROP FUNCTION uvse_org_savings_wallet_funding_accounts({_REQUEST})")
    op.execute(f"DROP FUNCTION uvse_org_savings_wallet_funding_terms({_REQUEST})")
    op.drop_table(_DECISION)
    op.drop_table(_REQUEST)
