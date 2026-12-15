"""Bind an exact issuer-funded reserve and paired par redemption journals."""

from collections.abc import Sequence
from uuid import UUID

import sqlalchemy as sa

from alembic import op

revision: str = "0154_capital_redemption_payment"
down_revision: str | None = "0153_capital_dividend_draft"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_I = "uvse_finance_capital_redemption_funding"
_V = "uvse_finance_capital_redemption_fund_vote"
_P = "uvse_finance_capital_redemption_posting"
_Q = "uvse_finance_capital_redemption_quote"
_L = "uvse_finance_capital_redemption_lot"
_D = "uvse_finance_capital_redemption_decision"
_T = "uvse_finance_share_capital_issuer_terms"
_HOLD = "finance.share_capital.redemption_funding"
_FUND = "finance.share_capital.redemption_reserve_funded"
_PAY = "finance.share_capital.redemption_settled"
_PREFIX = "finance:capital:redemption:quote:"
_BATCH = "uvse_finance_journal_batch"
_ENTRY = "uvse_finance_journal_entry"


def _ref(
    name: str, target: str, *, primary: bool = False, optional: bool = False
) -> sa.Column[UUID]:
    return sa.Column(
        name,
        sa.Uuid(),
        sa.ForeignKey(target, ondelete="RESTRICT"),
        primary_key=primary,
        nullable=optional,
    )


def upgrade() -> None:
    op.create_table(
        _I,
        _ref("quote_id", f"{_Q}.id", primary=True),
        _ref("source_wallet_id", "uvse_finance_wallet.id"),
        _ref("reserve_ledger_id", "uvse_finance_account.id"),
        _ref("hold_id", "uvse_finance_hold.id"),
        _ref("approval_policy_id", "uvse_finance_approval_policy.id"),
        sa.Column("amount_minor", sa.BigInteger(), nullable=False),
        sa.Column("reserve_floor_minor", sa.BigInteger(), nullable=False),
        sa.Column("evidence_id", sa.Uuid(), nullable=False),
        sa.Column("evidence_sha256", sa.String(64), nullable=False),
        sa.Column("request_sha256", sa.String(64), nullable=False),
        _ref("requester_id", "uvse_identity.id"),
        _ref("requester_assignment_id", "uvse_admin_assignment.id"),
        _ref("requester_session_id", "uvse_session.id"),
        _ref("audit_id", "uvse_audit_record.id"),
        sa.Column("requested_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("reserve_ledger_id"),
        sa.UniqueConstraint("hold_id"),
        sa.UniqueConstraint("audit_id"),
        sa.CheckConstraint("amount_minor > 0 AND reserve_floor_minor >= 0", name="amounts"),
        sa.CheckConstraint("expires_at > requested_at", name="window"),
        sa.CheckConstraint("evidence_sha256 ~ '^[a-f0-9]{64}$'", name="evidence_digest"),
        sa.CheckConstraint("request_sha256 ~ '^[a-f0-9]{64}$'", name="digest"),
    )
    op.create_index("ix_capital_redemption_funding_wallet", _I, ["source_wallet_id", "expires_at"])
    op.create_table(
        _V,
        _ref("quote_id", f"{_I}.quote_id", primary=True),
        sa.Column("side", sa.String(12), primary_key=True),
        sa.Column("decision", sa.String(10), nullable=False),
        sa.Column("request_sha256", sa.String(64), nullable=False),
        _ref("reviewer_id", "uvse_identity.id"),
        _ref("assignment_id", "uvse_admin_assignment.id"),
        _ref("session_id", "uvse_session.id"),
        _ref("audit_id", "uvse_audit_record.id"),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("audit_id"),
        sa.CheckConstraint("side IN ('branch','foundation')", name="side"),
        sa.CheckConstraint("decision IN ('approved','rejected')", name="decision"),
        sa.CheckConstraint("request_sha256 ~ '^[a-f0-9]{64}$'", name="digest"),
    )
    op.create_table(
        _P,
        _ref("quote_id", f"{_I}.quote_id", primary=True),
        sa.Column("amount_minor", sa.BigInteger(), nullable=False),
        sa.Column("issuer_posted_before", sa.BigInteger(), nullable=False),
        sa.Column("issuer_held_before", sa.BigInteger(), nullable=False),
        _ref("funding_actor_id", "uvse_identity.id"),
        _ref("funding_assignment_id", "uvse_admin_assignment.id"),
        _ref("funding_session_id", "uvse_session.id"),
        _ref("debit_limit_policy_id", "uvse_finance_debit_limit_policy.id", optional=True),
        _ref("fund_audit_id", "uvse_audit_record.id"),
        _ref("settlement_audit_id", "uvse_audit_record.id"),
        _ref("fund_journal_id", f"{_BATCH}.id"),
        _ref("settlement_journal_id", f"{_BATCH}.id"),
        sa.Column("posted_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("fund_audit_id"),
        sa.UniqueConstraint("settlement_audit_id"),
        sa.UniqueConstraint("fund_journal_id"),
        sa.UniqueConstraint("settlement_journal_id"),
        sa.CheckConstraint("amount_minor > 0", name="amount"),
        sa.CheckConstraint(
            "issuer_posted_before >= issuer_held_before AND issuer_held_before >= amount_minor",
            name="issuer_balance",
        ),
        sa.CheckConstraint("fund_journal_id <> settlement_journal_id", name="separate_journals"),
        sa.CheckConstraint("fund_audit_id <> settlement_audit_id", name="separate_audits"),
    )
    op.create_index("ix_capital_redemption_posted_at", _P, ["posted_at"])
    _install_retirement(enabled=True)
    _install_custody_and_quorum()
    _install_intent_guards()
    _install_posting_proof()
    _install_journal_fences()


def _install_retirement(*, enabled: bool) -> None:
    posted = (
        f"SELECT EXISTS (SELECT 1 FROM {_P} WHERE quote_id = quote_ref AND posted_at <= record_at)"
    )
    units = f"""
        SELECT coalesce(sum(lot.units), 0)::bigint FROM {_L} lot
        JOIN {_P} payment ON payment.quote_id = lot.quote_id
        WHERE lot.purchase_id = purchase_ref AND payment.posted_at <= record_at
    """
    settled = f"""
        SELECT coalesce(sum(quote.units), 0)::bigint FROM {_T} policy
        JOIN {_T} original ON original.issuer_id = policy.issuer_id AND original.class_code = policy.class_code
        JOIN {_Q} quote ON quote.issuer_terms_id = original.id
        JOIN {_P} payment ON payment.quote_id = quote.id
        WHERE policy.id = policy_ref AND quote.id IS DISTINCT FROM excluded_quote
          AND uvse_finance_group_same_person(holder_ref, quote.holder_id)
          AND payment.posted_at <= checked_at
          AND (payment.posted_at AT TIME ZONE 'Africa/Nairobi') >=
              date_trunc('year', checked_at AT TIME ZONE 'Africa/Nairobi')
    """
    capital_debit = f"""
        SELECT EXISTS (
            SELECT 1 FROM {_ENTRY} entry
            JOIN {_P} payment ON payment.settlement_journal_id = entry.journal_batch_id
            JOIN {_Q} quote ON quote.id = payment.quote_id
            JOIN uvse_finance_account holding ON holding.id = entry.account_id
            WHERE entry.id = entry_ref AND entry.direction = 'debit' AND entry.currency = 'KES'
              AND entry.amount_minor = payment.amount_minor
              AND holding.code = 'finance:mgr:share:' || quote.branch_id::text || ':' || quote.holder_id::text
        )
    """
    funding_unavailable = (
        f"""AND NOT EXISTS (
                SELECT 1 FROM {_V} vote WHERE vote.quote_id = quote.id AND vote.decision = 'rejected'
                  AND vote.decided_at <= record_at
            ) AND NOT EXISTS (
                SELECT 1 FROM {_I} intent WHERE intent.quote_id = quote.id AND intent.expires_at <= record_at
            )"""
        if enabled
        else ""
    )
    op.execute(f"""
        CREATE OR REPLACE FUNCTION uvse_capital_redemption_posted(quote_ref uuid, record_at timestamptz)
        RETURNS boolean LANGUAGE sql STABLE AS $$ {posted if enabled else "SELECT false"} $$;
        CREATE OR REPLACE FUNCTION uvse_capital_redeemed_units(purchase_ref uuid, record_at timestamptz)
        RETURNS bigint LANGUAGE sql STABLE AS $$ {units if enabled else "SELECT 0::bigint"} $$;
        CREATE OR REPLACE FUNCTION uvse_capital_redemption_settled_in_year(
            policy_ref uuid, holder_ref uuid, excluded_quote uuid, checked_at timestamptz
        ) RETURNS bigint LANGUAGE sql STABLE AS $$ {settled if enabled else "SELECT 0::bigint"} $$;
        CREATE OR REPLACE FUNCTION uvse_capital_redemption_capital_debit(entry_ref uuid)
        RETURNS boolean LANGUAGE sql STABLE AS $$ {capital_debit if enabled else "SELECT false"} $$;
        CREATE OR REPLACE FUNCTION uvse_capital_redemption_open(quote_ref uuid, record_at timestamptz)
        RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT EXISTS (
                SELECT 1 FROM {_Q} quote WHERE quote.id = quote_ref
                  AND quote.opened_at <= record_at AND quote.expires_at > record_at
                  AND NOT uvse_capital_redemption_posted(quote.id, record_at)
                  AND NOT EXISTS (
                      SELECT 1 FROM {_D} decision WHERE decision.quote_id = quote.id
                        AND decision.disposition = 'rejected' AND decision.decided_at <= record_at
                  )
                  {funding_unavailable}
            )
        $$;
    """)


def _install_custody_and_quorum() -> None:
    op.execute(f"""
        CREATE FUNCTION uvse_capital_redemption_wallet_proven(wallet_ref uuid)
        RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT EXISTS (
                SELECT 1 FROM uvse_finance_wallet wallet
                JOIN uvse_finance_wallet_balance balance ON balance.wallet_id = wallet.id
                WHERE wallet.id = wallet_ref
                  AND balance.posted_minor = (
                      SELECT coalesce(sum(CASE entry.direction
                          WHEN 'credit' THEN entry.amount_minor ELSE -entry.amount_minor END), 0)
                      FROM {_ENTRY} entry WHERE entry.account_id = wallet.ledger_account_id
                  )
                  AND balance.held_minor = (
                      SELECT coalesce(sum(hold.amount_minor), 0) FROM uvse_finance_hold hold
                      WHERE hold.wallet_id = wallet.id AND hold.state = 'active'
                  )
            )
        $$;

        CREATE FUNCTION uvse_capital_redemption_funding_policy(intent {_I}, checked_at timestamptz)
        RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT EXISTS (
                SELECT 1 FROM (
                    SELECT id, approval_ttl_seconds FROM uvse_finance_approval_policy
                    WHERE policy_key = 'finance.organization.source_approval'
                      AND state = 'published' AND effective_at <= checked_at
                    ORDER BY version DESC LIMIT 1
                ) policy
                JOIN {_Q} quote ON quote.id = intent.quote_id
                WHERE policy.id = intent.approval_policy_id
                  AND intent.expires_at = least(quote.expires_at,
                      intent.requested_at + make_interval(secs => policy.approval_ttl_seconds))
                  AND 2 >= 1 + coalesce((
                      SELECT max(tier.additional_approvals) FROM uvse_finance_approval_tier tier
                      WHERE tier.policy_id = policy.id AND tier.minimum_amount_minor <= intent.amount_minor
                  ), 0)
            )
        $$;

        CREATE FUNCTION uvse_capital_redemption_funding_digest(
            quote_ref uuid, wallet_ref uuid, reserve_ref uuid, hold_ref uuid, approval_ref uuid,
            floor_ref bigint, evidence_ref uuid, evidence_digest text, expires_ref timestamptz
        ) RETURNS text LANGUAGE sql STABLE AS $$
            SELECT encode(sha256(convert_to(jsonb_build_array(
                'uvse.share_capital.redemption.funding.v1', quote.id, quote.quote_sha256, quote.net_minor,
                wallet_ref, reserve_ref, hold_ref, approval_ref, floor_ref, evidence_ref, evidence_digest,
                extract(epoch FROM expires_ref)
            )::text, 'UTF8')), 'hex') FROM {_Q} quote WHERE quote.id = quote_ref
        $$;

        CREATE FUNCTION uvse_capital_redemption_custody(funding {_I})
        RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT EXISTS (
                SELECT 1 FROM {_Q} quote
                JOIN {_T} terms ON terms.id = quote.issuer_terms_id
                JOIN uvse_organization issuer ON issuer.id = terms.issuer_id
                JOIN uvse_organization branch ON branch.id = quote.branch_id
                JOIN uvse_finance_wallet source ON source.id = funding.source_wallet_id
                JOIN uvse_finance_account source_account ON source_account.id = source.ledger_account_id
                JOIN uvse_finance_account reserve ON reserve.id = funding.reserve_ledger_id
                WHERE quote.id = funding.quote_id AND quote.net_minor = funding.amount_minor
                  AND branch.parent_id = quote.custody_foundation_id
                  AND source.identity_id IS NULL AND source.organization_id = issuer.id
                  AND source.organization_kind = issuer.kind AND source.purpose = 'general'
                  AND issuer.id IN (branch.id, branch.parent_id) AND issuer.state = 'active'
                  AND source.currency = 'KES' AND source.state = 'active'
                  AND source_account.code = 'wallet:organization:' || issuer.id::text || chr(58) || 'general'
                  AND reserve.code = '{_PREFIX}' || quote.id::text
                  AND source_account.currency = 'KES' AND source_account.account_type = 'liability'
                  AND source_account.normal_side = 'credit' AND source_account.state = 'active'
                  AND reserve.currency = 'KES' AND reserve.account_type = 'liability' AND reserve.normal_side = 'credit'
                  AND reserve.state = 'active'
                  AND NOT EXISTS (SELECT 1 FROM uvse_finance_wallet WHERE ledger_account_id = reserve.id)
            )
        $$;

        CREATE FUNCTION uvse_capital_redemption_authorized(quote_ref uuid, checked_at timestamptz)
        RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT EXISTS (
                SELECT 1 FROM {_Q} quote
                JOIN {_I} funding ON funding.quote_id = quote.id
                JOIN {_T} terms ON terms.id = quote.issuer_terms_id
                JOIN uvse_organization branch ON branch.id = quote.branch_id
                JOIN {_D} branch_review ON branch_review.quote_id = quote.id AND branch_review.lane = 'branch'
                JOIN {_D} foundation_review ON foundation_review.quote_id = quote.id AND foundation_review.lane = 'foundation'
                JOIN {_V} branch_vote ON branch_vote.quote_id = quote.id AND branch_vote.side = 'branch'
                JOIN {_V} foundation_vote ON foundation_vote.quote_id = quote.id AND foundation_vote.side = 'foundation'
                WHERE quote.id = quote_ref AND quote.expires_at > checked_at AND funding.expires_at > checked_at
                  AND branch.parent_id = quote.custody_foundation_id
                  AND branch_review.disposition = 'approved' AND foundation_review.disposition = 'approved'
                  AND branch_vote.decision = 'approved' AND foundation_vote.decision = 'approved'
                  AND funding.requested_at >= foundation_review.decided_at
                  AND branch_vote.decided_at >= funding.requested_at
                  AND foundation_vote.decided_at >= branch_vote.decided_at AND foundation_vote.decided_at <= checked_at
                  AND NOT uvse_finance_group_same_person(branch_review.actor_id, foundation_review.actor_id)
                  AND NOT uvse_finance_group_same_person(branch_review.actor_id, quote.holder_id)
                  AND NOT uvse_finance_group_same_person(foundation_review.actor_id, quote.holder_id)
                  AND NOT uvse_finance_group_same_person(branch_vote.reviewer_id, foundation_vote.reviewer_id)
                  AND NOT uvse_finance_group_same_person(funding.requester_id, branch_vote.reviewer_id)
                  AND NOT uvse_finance_group_same_person(funding.requester_id, foundation_vote.reviewer_id)
                  AND NOT uvse_finance_group_same_person(funding.requester_id, quote.holder_id)
                  AND NOT uvse_finance_group_same_person(branch_vote.reviewer_id, quote.holder_id)
                  AND NOT uvse_finance_group_same_person(foundation_vote.reviewer_id, quote.holder_id)
                  AND uvse_share_capital_issuer_staff(
                      branch_review.assignment_id, branch_review.actor_id, branch.id, 'branch_admin', checked_at)
                  AND uvse_share_capital_issuer_staff(
                      foundation_review.assignment_id, foundation_review.actor_id, branch.parent_id, 'foundation_admin', checked_at)
                  AND uvse_share_capital_issuer_staff(
                      branch_vote.assignment_id, branch_vote.reviewer_id, branch.id, 'branch_admin', checked_at)
                  AND uvse_share_capital_issuer_staff(
                      foundation_vote.assignment_id, foundation_vote.reviewer_id, branch.parent_id, 'foundation_admin', checked_at)
                  AND uvse_share_capital_issuer_staff(
                      funding.requester_assignment_id, funding.requester_id, terms.issuer_id,
                      CASE WHEN terms.issuer_id = branch.id THEN 'branch_admin' ELSE 'foundation_admin' END, checked_at)
            )
        $$;
    """)


def _install_intent_guards() -> None:
    op.execute(f"""
        CREATE FUNCTION uvse_guard_capital_redemption_funding() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE quote {_Q}%ROWTYPE; terms {_T}%ROWTYPE; intent {_I}%ROWTYPE; earlier {_V}%ROWTYPE;
            side_scope uuid; side_role text; actor_ref uuid; checked_at timestamptz; foundation_ref uuid;
        BEGIN
            SELECT * INTO quote FROM {_Q} WHERE id = NEW.quote_id;
            SELECT * INTO terms FROM {_T} WHERE id = quote.issuer_terms_id;
            PERFORM uvse_capital_redemption_lock(terms.id);
            SELECT * INTO quote FROM {_Q} WHERE id = NEW.quote_id FOR UPDATE;
            SELECT parent_id INTO foundation_ref FROM uvse_organization
            WHERE id = quote.branch_id FOR SHARE;
            checked_at := clock_timestamp();
            IF current_setting('transaction_isolation') NOT IN ('read committed','read uncommitted') OR
                foundation_ref IS NULL OR quote.custody_foundation_id IS DISTINCT FROM foundation_ref OR
                NOT uvse_capital_redemption_open(quote.id, checked_at)
            THEN RAISE EXCEPTION 'Inactive or stale share redemption funding case' USING ERRCODE = '23514',
                CONSTRAINT = 'capital_redemption_funding_proof';
            END IF;
            IF TG_TABLE_NAME = '{_I}' THEN
                IF NEW.requested_at < transaction_timestamp() OR NEW.requested_at > checked_at
                    OR NEW.expires_at > quote.expires_at OR NEW.expires_at <= checked_at
                    OR NOT uvse_capital_redemption_policy_live(terms.id, checked_at)
                    OR NOT uvse_capital_redemption_custody(NEW)
                    OR NOT uvse_capital_redemption_funding_policy(NEW, checked_at)
                    OR NOT uvse_capital_redemption_wallet_proven(NEW.source_wallet_id)
                    OR uvse_finance_group_same_person(NEW.requester_id, quote.holder_id)
                    OR NOT uvse_share_capital_issuer_staff(
                        NEW.requester_assignment_id, NEW.requester_id, terms.issuer_id,
                        CASE WHEN terms.issuer_id = quote.branch_id THEN 'branch_admin' ELSE 'foundation_admin' END,
                        checked_at)
                    OR NOT uvse_mgr_cbo_guarantee_step_up(
                        NEW.requester_session_id, NEW.requester_id, 'admin', NEW.requester_assignment_id, checked_at)
                    OR NOT EXISTS (
                        SELECT 1 FROM {_D} review WHERE review.quote_id = quote.id AND review.lane = 'foundation'
                          AND review.disposition = 'approved' AND review.decided_at <= NEW.requested_at
                    )
                    OR NOT EXISTS (
                        SELECT 1 FROM uvse_finance_hold hold
                        JOIN uvse_finance_wallet_balance balance ON balance.wallet_id = hold.wallet_id
                        WHERE hold.id = NEW.hold_id AND hold.source_type = '{_HOLD}' AND hold.source_id = quote.id
                          AND hold.state = 'active' AND hold.wallet_id = NEW.source_wallet_id
                          AND hold.amount_minor = NEW.amount_minor AND hold.expires_at = NEW.expires_at
                          AND balance.posted_minor - balance.held_minor >= NEW.reserve_floor_minor
                    )
                    OR NEW.request_sha256 IS DISTINCT FROM uvse_capital_redemption_funding_digest(
                        quote.id, NEW.source_wallet_id, NEW.reserve_ledger_id, NEW.hold_id, NEW.approval_policy_id,
                        NEW.reserve_floor_minor, NEW.evidence_id, NEW.evidence_sha256, NEW.expires_at)
                    OR NOT EXISTS (
                        SELECT 1 FROM uvse_audit_record audit WHERE audit.id = NEW.audit_id
                          AND audit.actor_id = NEW.requester_id AND audit.actor_type = 'user'
                          AND audit.action = 'finance.share_capital.redemption_funding_requested'
                          AND audit.outcome = 'success' AND audit.resource_type = 'share_capital_redemption_funding'
                          AND audit.resource_id = quote.id AND audit.scope_id = quote.branch_id
                          AND audit.details->>'terms_sha256' = 'sha256:' || NEW.request_sha256
                    )
                THEN RAISE EXCEPTION 'Unproved exact issuer redemption reserve request' USING ERRCODE = '23514',
                    CONSTRAINT = 'capital_redemption_funding_proof';
                END IF;
            ELSE
                SELECT * INTO intent FROM {_I} WHERE quote_id = quote.id;
                SELECT * INTO earlier FROM {_V} WHERE quote_id = quote.id AND side = 'branch';
                IF NEW.side = 'branch' THEN side_scope := quote.branch_id; side_role := 'branch_admin';
                ELSE side_scope := quote.custody_foundation_id; side_role := 'foundation_admin'; END IF;
                actor_ref := NEW.reviewer_id;
                IF intent.quote_id IS NULL OR intent.expires_at <= checked_at
                    OR NEW.decided_at < greatest(transaction_timestamp(), intent.requested_at)
                    OR NEW.decided_at > checked_at OR NEW.request_sha256 IS DISTINCT FROM intent.request_sha256
                    OR uvse_finance_group_same_person(actor_ref, intent.requester_id)
                    OR uvse_finance_group_same_person(actor_ref, quote.holder_id)
                    OR (NEW.side = 'foundation' AND (
                        earlier.decision IS DISTINCT FROM 'approved'
                        OR uvse_finance_group_same_person(earlier.reviewer_id, actor_ref)
                    ))
                    OR NOT uvse_share_capital_issuer_staff(NEW.assignment_id, actor_ref, side_scope, side_role, checked_at)
                    OR NOT uvse_mgr_cbo_guarantee_step_up(
                        NEW.session_id, actor_ref, 'admin', NEW.assignment_id, checked_at)
                    OR NOT EXISTS (
                        SELECT 1 FROM uvse_audit_record audit WHERE audit.id = NEW.audit_id
                          AND audit.actor_id = actor_ref AND audit.actor_type = 'user'
                          AND audit.action = CASE WHEN NEW.decision = 'approved'
                              THEN 'finance.share_capital.redemption_funding_approved'
                              ELSE 'finance.share_capital.redemption_funding_rejected' END
                          AND audit.outcome = 'success' AND audit.resource_type = 'share_capital_redemption_funding'
                          AND audit.resource_id = quote.id AND audit.scope_id = quote.branch_id
                          AND audit.details->>'terms_sha256' = 'sha256:' || NEW.request_sha256
                    )
                THEN RAISE EXCEPTION 'Unproved independent issuer reserve decision' USING ERRCODE = '23514',
                    CONSTRAINT = 'capital_redemption_funding_proof';
                END IF;
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE TRIGGER capital_redemption_fund_intent_proof BEFORE INSERT ON {_I}
            FOR EACH ROW EXECUTE FUNCTION uvse_guard_capital_redemption_funding();
        CREATE TRIGGER capital_redemption_fund_vote_proof BEFORE INSERT ON {_V}
            FOR EACH ROW EXECUTE FUNCTION uvse_guard_capital_redemption_funding();
    """)
    for table in (_I, _V, _P):
        op.execute(f"""
            CREATE TRIGGER capital_redemption_immutable BEFORE UPDATE OR DELETE ON {table}
                FOR EACH ROW EXECUTE FUNCTION uvse_guard_capital_redemption_immutable();
            CREATE TRIGGER capital_redemption_retain BEFORE TRUNCATE ON {table}
                FOR EACH STATEMENT EXECUTE FUNCTION uvse_guard_capital_redemption_immutable();
        """)


def _install_posting_proof() -> None:
    op.execute(f"""
        CREATE FUNCTION uvse_guard_capital_redemption_posting() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE posting {_P}%ROWTYPE; intent {_I}%ROWTYPE; quote {_Q}%ROWTYPE;
            source_ledger uuid; member_ledger uuid; capital_ledger uuid; foundation_ref uuid;
            decision {_V}%ROWTYPE; snapshot_at timestamptz; completed_at timestamptz;
        BEGIN
            posting := NEW;
            SELECT * INTO intent FROM {_I} WHERE quote_id = posting.quote_id;
            SELECT * INTO quote FROM {_Q} WHERE id = posting.quote_id;
            PERFORM uvse_capital_redemption_lock(quote.issuer_terms_id);
            SELECT * INTO decision FROM {_V} WHERE quote_id = quote.id AND side = 'foundation';
            SELECT parent_id INTO foundation_ref FROM uvse_organization
            WHERE id = quote.branch_id FOR SHARE;
            SELECT ledger_account_id INTO source_ledger FROM uvse_finance_wallet WHERE id = intent.source_wallet_id;
            SELECT wallet.ledger_account_id INTO member_ledger
            FROM uvse_finance_wallet wallet
            JOIN uvse_finance_account account ON account.id = wallet.ledger_account_id
            WHERE wallet.id = quote.wallet_id AND wallet.identity_id = quote.holder_id
              AND wallet.organization_id IS NULL AND wallet.state = 'active'
              AND wallet.purpose = 'personal' AND wallet.currency = 'KES'
              AND account.code = 'wallet:identity:' || quote.holder_id::text || chr(58) || 'personal'
              AND account.state = 'active' AND account.currency = 'KES'
              AND account.account_type = 'liability' AND account.normal_side = 'credit';
            SELECT id INTO capital_ledger FROM uvse_finance_account
            WHERE code = 'finance:mgr:share:' || quote.branch_id::text || ':' || quote.holder_id::text
              AND state = 'active' AND currency = 'KES' AND account_type = 'liability' AND normal_side = 'credit';
            snapshot_at := posting.posted_at - interval '1 microsecond';
            IF current_setting('transaction_isolation') NOT IN ('read committed','read uncommitted')
                OR posting.posted_at < transaction_timestamp() OR posting.posted_at > clock_timestamp()
                OR quote.id IS NULL OR intent.quote_id IS NULL OR foundation_ref IS NULL
                OR quote.custody_foundation_id IS DISTINCT FROM foundation_ref
                OR source_ledger IS NULL OR member_ledger IS NULL OR capital_ledger IS NULL
                OR posting.amount_minor <> quote.net_minor OR intent.amount_minor <> posting.amount_minor
                OR intent.reserve_ledger_id IN (source_ledger, member_ledger, capital_ledger)
                OR source_ledger IN (member_ledger, capital_ledger) OR capital_ledger = member_ledger
                OR posting.funding_actor_id IS DISTINCT FROM decision.reviewer_id
                OR posting.funding_assignment_id IS DISTINCT FROM decision.assignment_id
                OR NOT uvse_mgr_cbo_guarantee_step_up(
                    posting.funding_session_id, posting.funding_actor_id, 'admin',
                    posting.funding_assignment_id, posting.posted_at)
                OR NOT uvse_capital_redemption_authorized(quote.id, posting.posted_at)
                OR NOT uvse_capital_redemption_holder_current(
                    quote.holder_id, quote.membership_id, quote.branch_id, posting.posted_at)
                OR NOT uvse_capital_redemption_custody(intent)
                OR NOT uvse_capital_redemption_funding_policy(intent, posting.posted_at)
                OR posting.debit_limit_policy_id IS DISTINCT FROM (
                    SELECT id FROM uvse_finance_debit_limit_policy
                    WHERE published_at IS NOT NULL ORDER BY version DESC LIMIT 1
                )
                OR NOT uvse_capital_redemption_wallet_proven(intent.source_wallet_id)
                OR NOT uvse_capital_redemption_wallet_proven(quote.wallet_id)
                OR NOT uvse_capital_redemption_lots_valid(quote.id, snapshot_at)
                OR posting.issuer_posted_before - posting.issuer_held_before < intent.reserve_floor_minor
                OR NOT EXISTS (
                    SELECT 1 FROM uvse_finance_hold hold
                    JOIN uvse_finance_wallet_balance balance ON balance.wallet_id = hold.wallet_id
                    JOIN {_BATCH} funding ON funding.id = posting.fund_journal_id
                    WHERE hold.id = intent.hold_id AND hold.source_type = '{_HOLD}' AND hold.source_id = quote.id
                      AND hold.state = 'consumed' AND hold.wallet_id = intent.source_wallet_id
                      AND hold.amount_minor = posting.amount_minor AND hold.expires_at = intent.expires_at
                      AND hold.finalized_at >= transaction_timestamp() AND hold.finalized_at <= funding.posted_at
                      AND funding.posted_at <= posting.posted_at
                      AND balance.posted_minor = posting.issuer_posted_before
                      AND balance.held_minor = posting.issuer_held_before - hold.amount_minor
                )
                OR NOT uvse_mgr_reversal_journal_pair(
                    posting.fund_journal_id, posting.fund_audit_id, '{_FUND}', quote.id,
                    source_ledger, intent.reserve_ledger_id, posting.amount_minor)
                OR NOT EXISTS (
                    SELECT 1 FROM {_BATCH} payment WHERE payment.id = posting.settlement_journal_id
                      AND payment.source_type = '{_PAY}' AND payment.source_id = quote.id
                      AND payment.state = 'posted' AND payment.posted_at = posting.posted_at
                      AND payment.audit_record_id = posting.settlement_audit_id
                      AND 4 = (SELECT count(*) FROM {_ENTRY} entry WHERE entry.journal_batch_id = payment.id)
                      AND NOT EXISTS (
                          SELECT account_id, direction, posting.amount_minor, 'KES' FROM (
                              VALUES (capital_ledger, 'debit'), (source_ledger, 'credit'),
                                     (intent.reserve_ledger_id, 'debit'), (member_ledger, 'credit')
                          ) expected(account_id, direction)
                          EXCEPT ALL
                          SELECT entry.account_id, entry.direction, entry.amount_minor, entry.currency
                          FROM {_ENTRY} entry WHERE entry.journal_batch_id = payment.id
                      )
                )
                OR NOT EXISTS (
                    SELECT 1 FROM uvse_audit_record fund
                    JOIN uvse_audit_record settled ON settled.id = posting.settlement_audit_id
                    WHERE fund.id = posting.fund_audit_id AND fund.action = '{_FUND}'
                      AND fund.resource_type = 'share_capital_redemption_funding'
                      AND settled.action = '{_PAY}' AND settled.resource_type = 'share_capital_redemption'
                      AND fund.outcome = 'success' AND settled.outcome = 'success'
                      AND fund.request_id = settled.request_id
                      AND fund.resource_id = quote.id AND settled.resource_id = quote.id
                      AND fund.scope_id = quote.branch_id AND settled.scope_id = quote.branch_id
                      AND fund.actor_type = 'user' AND settled.actor_type = 'user'
                      AND fund.actor_id = posting.funding_actor_id AND settled.actor_id = posting.funding_actor_id
                      AND fund.details->>'terms_sha256' = 'sha256:' || intent.request_sha256
                      AND settled.details->>'terms_sha256' = 'sha256:' || quote.quote_sha256
                      AND fund.details->>'debit_limit_policy_id' IS NOT DISTINCT FROM posting.debit_limit_policy_id::text
                )
            THEN
                RAISE EXCEPTION 'Unproved issuer-funded capital retirement and exact wallet restoration'
                    USING ERRCODE = '23514', CONSTRAINT = 'capital_redemption_posting_proof';
            END IF;
            completed_at := clock_timestamp();
            IF NOT uvse_mgr_cbo_guarantee_step_up(
                    posting.funding_session_id, posting.funding_actor_id, 'admin',
                    posting.funding_assignment_id, completed_at)
                OR NOT uvse_capital_redemption_authorized(quote.id, completed_at)
                OR NOT uvse_capital_redemption_holder_current(
                    quote.holder_id, quote.membership_id, quote.branch_id, completed_at)
                OR NOT uvse_capital_redemption_funding_policy(intent, completed_at)
                OR NOT uvse_capital_redemption_policy_live(quote.issuer_terms_id, completed_at)
            THEN
                RAISE EXCEPTION 'Redemption authority expired before completion'
                    USING ERRCODE = '23514', CONSTRAINT = 'capital_redemption_posting_proof';
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE CONSTRAINT TRIGGER capital_redemption_posting_proof AFTER INSERT ON {_P}
            DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION uvse_guard_capital_redemption_posting();
    """)


def _install_journal_fences() -> None:
    op.execute(f"""
        CREATE FUNCTION uvse_guard_capital_redemption_journal() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE journal {_BATCH}%ROWTYPE; dedicated uuid; posting {_P}%ROWTYPE;
        BEGIN
            IF TG_TABLE_NAME = '{_BATCH}' THEN journal := NEW;
            ELSE
                SELECT * INTO journal FROM {_BATCH} WHERE id = NEW.journal_batch_id;
                SELECT funding.quote_id INTO dedicated FROM {_I} funding WHERE funding.reserve_ledger_id = NEW.account_id;
                IF dedicated IS NULL AND EXISTS (
                    SELECT 1 FROM uvse_finance_account WHERE id = NEW.account_id AND code LIKE '{_PREFIX}%'
                ) THEN
                    RAISE EXCEPTION 'Unregistered dedicated share redemption reserve'
                        USING ERRCODE = '23514', CONSTRAINT = 'capital_redemption_reserve_proof';
                END IF;
            END IF;
            IF dedicated IS NOT NULL OR journal.source_type IN ('{_FUND}', '{_PAY}') THEN
                SELECT * INTO posting FROM {_P} WHERE quote_id = journal.source_id;
                IF posting.quote_id IS NULL OR (dedicated IS NOT NULL AND dedicated <> posting.quote_id)
                    OR (journal.source_type = '{_FUND}' AND journal.id <> posting.fund_journal_id)
                    OR (journal.source_type = '{_PAY}' AND journal.id <> posting.settlement_journal_id)
                    OR journal.source_type NOT IN ('{_FUND}', '{_PAY}')
                THEN RAISE EXCEPTION 'Dedicated share redemption journals require the exact paired settlement'
                    USING ERRCODE = '23514', CONSTRAINT = 'capital_redemption_reserve_proof'; END IF;
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE CONSTRAINT TRIGGER capital_redemption_batch_proof AFTER INSERT ON {_BATCH}
            DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.source_type IN ('{_FUND}', '{_PAY}'))
            EXECUTE FUNCTION uvse_guard_capital_redemption_journal();
        CREATE CONSTRAINT TRIGGER capital_redemption_reserve_proof AFTER INSERT ON {_ENTRY}
            DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION uvse_guard_capital_redemption_journal();

        CREATE FUNCTION uvse_guard_capital_redemption_hold() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE funding {_I}%ROWTYPE; current_hold uvse_finance_hold%ROWTYPE;
        BEGIN
            SELECT * INTO funding FROM {_I} WHERE quote_id = NEW.source_id AND hold_id = NEW.id;
            SELECT * INTO current_hold FROM uvse_finance_hold WHERE id = NEW.id;
            IF funding.quote_id IS NULL OR current_hold.wallet_id <> funding.source_wallet_id
                OR current_hold.amount_minor <> funding.amount_minor OR current_hold.expires_at <> funding.expires_at
                OR (current_hold.state = 'consumed' AND NOT EXISTS (
                    SELECT 1 FROM {_P} posting WHERE posting.quote_id = funding.quote_id
                ))
                OR (current_hold.state = 'released' AND NOT EXISTS (
                    SELECT 1 FROM {_V} vote WHERE vote.quote_id = funding.quote_id AND vote.decision = 'rejected'
                ))
                OR (current_hold.state = 'expired' AND current_hold.finalized_at < funding.expires_at)
            THEN RAISE EXCEPTION 'Unproved issuer share redemption funding hold'
                USING ERRCODE = '23514', CONSTRAINT = 'capital_redemption_funding_hold_proof'; END IF;
            RETURN NEW;
        END;
        $$;
        CREATE CONSTRAINT TRIGGER capital_redemption_funding_hold_proof AFTER INSERT OR UPDATE ON uvse_finance_hold
            DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.source_type = '{_HOLD}')
            EXECUTE FUNCTION uvse_guard_capital_redemption_hold();

        CREATE FUNCTION uvse_guard_capital_redemption_hold_retention() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP = 'TRUNCATE' THEN
                IF EXISTS (SELECT 1 FROM uvse_finance_hold WHERE source_type = '{_HOLD}') THEN
                    RAISE EXCEPTION 'Issuer redemption hold evidence is immutable' USING ERRCODE = '23514';
                END IF;
                RETURN NULL;
            END IF;
            IF TG_OP = 'DELETE' OR OLD.state <> 'active'
                OR (to_jsonb(OLD) - ARRAY['state','finalized_at']) IS DISTINCT FROM
                    (to_jsonb(NEW) - ARRAY['state','finalized_at'])
            THEN RAISE EXCEPTION 'Issuer redemption hold evidence is immutable' USING ERRCODE = '23514'; END IF;
            RETURN NEW;
        END;
        $$;
        CREATE TRIGGER capital_redemption_hold_retention BEFORE UPDATE OR DELETE ON uvse_finance_hold
            FOR EACH ROW WHEN (OLD.source_type = '{_HOLD}')
            EXECUTE FUNCTION uvse_guard_capital_redemption_hold_retention();
        CREATE TRIGGER capital_redemption_hold_not_truncated BEFORE TRUNCATE ON uvse_finance_hold
            FOR EACH STATEMENT EXECUTE FUNCTION uvse_guard_capital_redemption_hold_retention();
    """)


def downgrade() -> None:
    op.execute(f"LOCK TABLE {_I}, {_V}, {_P} IN ACCESS EXCLUSIVE MODE")
    if op.get_bind().scalar(sa.text(f"SELECT EXISTS (SELECT 1 FROM {_I})")):
        raise RuntimeError("Issuer redemption funding and settlement evidence must be retained.")
    _install_retirement(enabled=False)
    op.execute(f"""
        DROP TRIGGER capital_redemption_funding_hold_proof ON uvse_finance_hold;
        DROP TRIGGER capital_redemption_hold_not_truncated ON uvse_finance_hold;
        DROP TRIGGER capital_redemption_hold_retention ON uvse_finance_hold;
        DROP TRIGGER capital_redemption_reserve_proof ON {_ENTRY};
        DROP TRIGGER capital_redemption_batch_proof ON {_BATCH};
        DROP FUNCTION uvse_guard_capital_redemption_hold();
        DROP FUNCTION uvse_guard_capital_redemption_hold_retention();
        DROP FUNCTION uvse_guard_capital_redemption_journal();
        DROP FUNCTION uvse_capital_redemption_authorized(uuid,timestamptz);
        DROP FUNCTION uvse_capital_redemption_wallet_proven(uuid);
        DROP FUNCTION uvse_capital_redemption_funding_policy({_I},timestamptz);
        DROP FUNCTION uvse_capital_redemption_custody({_I});
        DROP FUNCTION uvse_capital_redemption_funding_digest(uuid,uuid,uuid,uuid,uuid,bigint,uuid,text,timestamptz);
    """)
    op.drop_table(_P)
    op.drop_table(_V)
    op.drop_table(_I)
    op.execute("DROP FUNCTION uvse_guard_capital_redemption_posting()")
    op.execute("DROP FUNCTION uvse_guard_capital_redemption_funding()")
