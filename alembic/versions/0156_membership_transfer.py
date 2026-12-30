"""Require two original-scope decisions for a cross-CBO membership transfer."""

from collections.abc import Sequence
from uuid import UUID

import sqlalchemy as sa

from alembic import op

revision: str = "0156_membership_transfer"
down_revision: str | None = "0155_capital_dividend_settlement"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_CASE = "uvse_membership_transfer"
_VOTE = "uvse_membership_transfer_vote"
_ORGANIZATION = "uvse_organization"
_MEMBERSHIP = "uvse_membership"
_IDENTITY = "uvse_identity"
_AUDIT = "uvse_audit_record"
_INBOX = "uvse_notification_inbox"
_INBOX_CHECK = "ck_uvse_notification_inbox_notice_kind"
_NOTICE_KINDS = (
    "community.membership_transfer.requested",
    "community.membership_transfer.approved",
    "community.membership_transfer.rejected",
    "community.membership_transfer.cancelled",
)


def _notice_expression() -> str:
    expression = op.get_bind().scalar(
        sa.text(
            "SELECT pg_get_expr(conbin, conrelid) FROM pg_constraint "
            "WHERE conrelid = 'uvse_notification_inbox'::regclass AND conname = :name"
        ),
        {"name": _INBOX_CHECK},
    )
    if not isinstance(expression, str):
        raise RuntimeError("Notification notice-kind constraint is missing")
    return expression


def _replace_notice_constraint(expression: str) -> None:
    op.drop_constraint(op.f(_INBOX_CHECK), _INBOX, type_="check")
    op.create_check_constraint(op.f(_INBOX_CHECK), _INBOX, expression)


def _ref(
    name: str, table: str, *, nullable: bool = False, unique: bool = False, primary: bool = False
) -> sa.Column[UUID]:
    return sa.Column(
        name,
        sa.Uuid(),
        sa.ForeignKey(f"{table}.id", ondelete="RESTRICT"),
        nullable=nullable,
        unique=unique,
        primary_key=primary,
    )


def upgrade() -> None:
    kinds = ", ".join(f"'{kind}'" for kind in _NOTICE_KINDS)
    _replace_notice_constraint(f"({_notice_expression()}) OR notice_kind IN ({kinds})")
    op.create_table(
        _CASE,
        sa.Column("id", sa.Uuid(), primary_key=True),
        _ref("member_id", _IDENTITY),
        _ref("source_membership_id", _MEMBERSHIP),
        sa.Column("source_version", sa.Integer(), nullable=False),
        _ref("source_cbo_id", _ORGANIZATION),
        _ref("source_group_id", _ORGANIZATION, nullable=True),
        _ref("source_branch_id", _ORGANIZATION),
        _ref("destination_cbo_id", _ORGANIZATION),
        _ref("destination_branch_id", _ORGANIZATION),
        _ref("foundation_id", _ORGANIZATION),
        sa.Column("terms_sha256", sa.String(64), nullable=False),
        sa.Column("state", sa.String(16), nullable=False),
        sa.Column("requested_at", sa.DateTime(timezone=True), nullable=False),
        _ref("request_audit_id", _AUDIT, unique=True),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=True),
        _ref("decision_audit_id", _AUDIT, nullable=True, unique=True),
        _ref("destination_membership_id", _MEMBERSHIP, nullable=True, unique=True),
        sa.CheckConstraint("source_cbo_id <> destination_cbo_id", name="different_cbos"),
        sa.CheckConstraint("source_version > 0", name="source_version"),
        sa.CheckConstraint("terms_sha256 ~ '^[0-9a-f]{64}$'", name="digest"),
        sa.CheckConstraint("state IN ('pending','approved','rejected','cancelled')", name="state"),
        sa.CheckConstraint(
            "(state = 'approved') = (destination_membership_id IS NOT NULL)", name="destination"
        ),
        sa.CheckConstraint(
            "(state = 'pending' AND decided_at IS NULL AND decision_audit_id IS NULL) OR "
            "(state <> 'pending' AND decided_at IS NOT NULL AND decision_audit_id IS NOT NULL)",
            name="decision",
        ),
    )
    op.create_index("ix_membership_transfer_member", _CASE, ["member_id", "id"])
    op.create_index(
        "uq_membership_transfer_pending",
        _CASE,
        ["source_membership_id"],
        unique=True,
        postgresql_where=sa.text("state = 'pending'"),
    )
    op.create_table(
        _VOTE,
        _ref("transfer_id", _CASE, primary=True),
        sa.Column("side", sa.String(12), primary_key=True),
        sa.Column("decision", sa.String(12), nullable=False),
        _ref("reviewer_id", _IDENTITY),
        _ref("assignment_id", "uvse_admin_assignment"),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=False),
        _ref("audit_id", _AUDIT, unique=True),
        sa.UniqueConstraint(
            "transfer_id", "reviewer_id", name="uq_membership_transfer_vote_reviewer"
        ),
        sa.CheckConstraint("side IN ('source','destination')", name="side"),
        sa.CheckConstraint("decision IN ('approved','rejected')", name="decision"),
    )
    _proofs()


def _proofs() -> None:
    op.execute(f"""
        CREATE FUNCTION uvse_membership_transfer_digest(
            case_id uuid, member_id uuid, source_membership uuid, source_version integer,
            source_cbo uuid, source_group uuid, source_branch uuid, destination_cbo uuid,
            destination_branch uuid, foundation_id uuid
        ) RETURNS text LANGUAGE sql IMMUTABLE AS $$
            SELECT encode(sha256(convert_to(jsonb_build_array(
                'uvse.membership.transfer.v1', case_id, member_id, source_membership, source_version,
                source_cbo, source_group, source_branch, destination_cbo, destination_branch, foundation_id
            )::text, 'UTF8')), 'hex')
        $$;

        CREATE FUNCTION uvse_membership_transfer_scope_current(move {_CASE})
        RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT EXISTS (
                SELECT 1 FROM {_ORGANIZATION} foundation
                JOIN {_ORGANIZATION} source_branch ON source_branch.parent_id = foundation.id
                JOIN {_ORGANIZATION} destination_branch ON destination_branch.parent_id = foundation.id
                JOIN {_ORGANIZATION} source_cbo ON source_cbo.parent_id = source_branch.id
                JOIN {_ORGANIZATION} destination_cbo ON destination_cbo.parent_id = destination_branch.id
                WHERE foundation.id = move.foundation_id AND foundation.kind = 'foundation'
                  AND source_branch.id = move.source_branch_id AND source_branch.kind = 'branch'
                  AND destination_branch.id = move.destination_branch_id AND destination_branch.kind = 'branch'
                  AND source_cbo.id = move.source_cbo_id AND source_cbo.kind = 'cbo'
                  AND destination_cbo.id = move.destination_cbo_id AND destination_cbo.kind = 'cbo'
                  AND foundation.state = 'active' AND source_branch.state = 'active'
                  AND destination_branch.state = 'active' AND source_cbo.state = 'active'
                  AND destination_cbo.state = 'active'
                  AND (move.source_group_id IS NULL OR EXISTS (
                      SELECT 1 FROM {_ORGANIZATION} member_group
                      WHERE member_group.id = move.source_group_id AND member_group.kind = 'group'
                        AND member_group.parent_id = source_cbo.id AND member_group.state = 'active'
                  ))
            )
        $$;

        CREATE FUNCTION uvse_membership_transfer_staff(move {_CASE}, ballot {_VOTE}, at_time timestamptz)
        RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT EXISTS (
                SELECT 1 FROM uvse_admin_assignment assignment
                JOIN {_IDENTITY} reviewer ON reviewer.id = assignment.user_id
                WHERE ballot.transfer_id = move.id AND assignment.id = ballot.assignment_id
                  AND assignment.user_id = ballot.reviewer_id AND reviewer.status = 'active'
                  AND assignment.state = 'active' AND assignment.starts_at <= at_time
                  AND (assignment.expires_at IS NULL OR assignment.expires_at > at_time)
                  AND NOT uvse_finance_group_same_person(ballot.reviewer_id, move.member_id)
                  AND ((move.source_branch_id = move.destination_branch_id AND assignment.role = 'cbo_admin'
                      AND assignment.organization_id = CASE ballot.side WHEN 'source'
                          THEN move.source_cbo_id ELSE move.destination_cbo_id END)
                    OR (move.source_branch_id <> move.destination_branch_id AND assignment.role = 'branch_admin'
                      AND assignment.organization_id = CASE ballot.side WHEN 'source'
                          THEN move.source_branch_id ELSE move.destination_branch_id END))
            )
        $$;

        CREATE FUNCTION uvse_membership_transfer_blocked(move {_CASE})
        RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT EXISTS (
                SELECT 1 FROM uvse_executive_appointment office
                WHERE office.membership_id = move.source_membership_id AND office.state = 'active'
            ) OR EXISTS (
                SELECT 1 FROM uvse_group_placement_request placement
                WHERE placement.membership_id = move.source_membership_id AND placement.state = 'pending'
            ) OR EXISTS (
                SELECT 1 FROM uvse_finance_contribution_subscription enrolled
                JOIN uvse_finance_contribution_obligation obligation ON obligation.id = enrolled.obligation_id
                WHERE enrolled.member_id = move.member_id AND enrolled.state IN ('invited','requested','active')
                  AND obligation.organization_id IN (move.source_group_id, move.source_cbo_id, move.source_branch_id)
                  AND obligation.state = 'open'
            ) OR EXISTS (
                SELECT 1 FROM uvse_finance_merry_go_round_recipient recipient
                JOIN uvse_finance_contribution_program program ON program.id = recipient.program_id
                WHERE recipient.membership_id = move.source_membership_id
                  AND program.state IN ('approved','active','paused')
                  AND recipient.rotation_number = (
                      SELECT max(current_recipient.rotation_number)
                      FROM uvse_finance_merry_go_round_recipient current_recipient
                      WHERE current_recipient.program_id = program.id
                  )
                  AND NOT EXISTS (
                      SELECT 1 FROM uvse_finance_merry_go_round_exit departure
                      WHERE departure.recipient_id = recipient.id AND departure.program_id = recipient.program_id
                  )
            ) OR EXISTS (
                SELECT 1 FROM uvse_finance_mgr_enrollment entrant
                JOIN uvse_finance_contribution_program program ON program.id = entrant.program_id
                WHERE entrant.membership_id = move.source_membership_id
                  AND entrant.state IN ('requested','approved')
                  AND program.state IN ('proposed','approved','active','paused')
            ) OR EXISTS (
                SELECT 1 FROM uvse_finance_contribution_program program
                JOIN uvse_finance_contribution_participation member ON member.program_id = program.id
                WHERE program.program_type = 'organization_goal'
                  AND program.scope_organization_id IN (move.source_group_id, move.source_cbo_id)
                  AND program.state IN ('approved','active','paused')
                  AND member.identity_id = move.member_id AND member.state IN ('requested','approved')
            ) OR EXISTS (
                SELECT 1 FROM uvse_finance_collective_goal_plan plan
                JOIN uvse_finance_contribution_program program ON program.id = plan.goal_id
                WHERE plan.beneficiary_membership_id = move.source_membership_id
                  AND program.state IN ('proposed','pending_admin_approval','approved','active','paused')
                  AND NOT EXISTS (
                      SELECT 1 FROM uvse_finance_collective_goal_plan later
                      WHERE later.goal_id = plan.goal_id AND later.revision > plan.revision
                  )
            ) OR EXISTS (
                SELECT 1 FROM uvse_finance_grow_matching_claim claim
                LEFT JOIN uvse_finance_grow_matching_verification proof ON proof.claim_id = claim.id
                LEFT JOIN uvse_finance_grow_matching_grant_settlement paid ON paid.claim_id = claim.id
                WHERE claim.membership_id = move.source_membership_id AND paid.claim_id IS NULL
                  AND proof.decision IS DISTINCT FROM 'declined'
            ) OR EXISTS (
                SELECT 1 FROM uvse_finance_capital_redemption_quote quote
                JOIN uvse_finance_capital_redemption_funding intent ON intent.quote_id = quote.id
                JOIN uvse_finance_hold hold ON hold.id = intent.hold_id
                WHERE quote.membership_id = move.source_membership_id AND hold.state = 'active'
            ) OR EXISTS (
                SELECT 1 FROM uvse_finance_mgr_cbo_guarantee_commitment agreement
                JOIN uvse_finance_mgr_cbo_guarantee_installment installment ON installment.commitment_id = agreement.id
                LEFT JOIN uvse_finance_mgr_cbo_guarantee_repayment payment
                    ON payment.commitment_id = installment.commitment_id AND payment.ordinal = installment.ordinal
                LEFT JOIN uvse_finance_mgr_cbo_guarantee_void cancelled ON cancelled.commitment_id = agreement.id
                WHERE agreement.membership_id = move.source_membership_id
                    AND payment.id IS NULL AND cancelled.commitment_id IS NULL
            ) OR EXISTS (
                SELECT 1 FROM uvse_finance_welfare_fund_proposal proposal
                JOIN uvse_finance_welfare_fund fund ON fund.proposal_id = proposal.id
                WHERE proposal.beneficiary_membership_id = move.source_membership_id
                  AND (fund.closed_at IS NULL OR 0 <> (
                      SELECT coalesce(sum(CASE WHEN entry.direction = 'credit' THEN entry.amount_minor
                          ELSE -entry.amount_minor END), 0)
                      FROM uvse_finance_journal_entry entry WHERE entry.account_id = fund.ledger_account_id
                  ))
            )
        $$;

        CREATE FUNCTION uvse_membership_transfer_guard() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE move {_CASE}%ROWTYPE; clock_at timestamptz := clock_timestamp();
        BEGIN
            IF TG_OP IN ('DELETE','TRUNCATE') THEN
                RAISE EXCEPTION 'Membership transfer history is immutable' USING ERRCODE = '23514';
            END IF;
            IF TG_TABLE_NAME = '{_VOTE}' THEN
                IF TG_OP <> 'INSERT' THEN
                    RAISE EXCEPTION 'Membership transfer vote is immutable' USING ERRCODE = '23514';
                END IF;
                SELECT * INTO move FROM {_CASE} WHERE id = NEW.transfer_id FOR UPDATE;
                IF move.state IS DISTINCT FROM 'pending' OR NOT uvse_membership_transfer_scope_current(move)
                    OR NEW.decided_at NOT BETWEEN greatest(move.requested_at, transaction_timestamp()) AND clock_at
                    OR NOT uvse_membership_transfer_staff(move, NEW, clock_at)
                    OR (NEW.decision = 'approved' AND uvse_membership_transfer_blocked(move))
                    OR EXISTS (
                        SELECT 1 FROM {_VOTE} other WHERE other.transfer_id = move.id
                          AND uvse_finance_group_same_person(NEW.reviewer_id, other.reviewer_id)
                    )
                    OR NOT EXISTS (
                        SELECT 1 FROM {_AUDIT} audit WHERE audit.id = NEW.audit_id
                          AND audit.actor_type = 'user' AND audit.actor_id = NEW.reviewer_id
                          AND audit.action = 'membership_transfer.reviewed' AND audit.outcome = 'success'
                          AND audit.resource_type = 'membership_transfer' AND audit.resource_id = move.id
                          AND audit.details->>'terms_sha256' = 'sha256:' || move.terms_sha256
                          AND audit.details->>'reason_code' = NEW.side AND audit.details->>'state' = NEW.decision
                    )
                THEN
                    RAISE EXCEPTION 'Membership transfer vote is unavailable' USING ERRCODE = '23514',
                       CONSTRAINT = 'membership_transfer_proof';
                END IF;
                RETURN NEW;
            END IF;
            IF TG_OP = 'INSERT' THEN
                IF NEW.state <> 'pending' OR NOT uvse_membership_transfer_scope_current(NEW)
                    OR NEW.requested_at NOT BETWEEN transaction_timestamp() AND clock_at
                    OR NEW.terms_sha256 <> uvse_membership_transfer_digest(
                        NEW.id, NEW.member_id, NEW.source_membership_id, NEW.source_version,
                        NEW.source_cbo_id, NEW.source_group_id, NEW.source_branch_id, NEW.destination_cbo_id,
                        NEW.destination_branch_id, NEW.foundation_id
                    ) OR NOT EXISTS (
                        SELECT 1 FROM {_MEMBERSHIP} source WHERE source.id = NEW.source_membership_id
                          AND source.user_id = NEW.member_id AND source.cbo_id = NEW.source_cbo_id
                          AND source.group_id IS NOT DISTINCT FROM NEW.source_group_id AND source.version = NEW.source_version
                          AND source.state = 'active' AND source.starts_at <= clock_at
                          AND (source.expires_at IS NULL OR source.expires_at > clock_at)
                    ) OR NOT EXISTS (
                        SELECT 1 FROM {_AUDIT} audit WHERE audit.id = NEW.request_audit_id
                          AND audit.actor_type = 'user' AND audit.actor_id = NEW.member_id
                          AND audit.action = 'membership_transfer.requested' AND audit.outcome = 'success'
                          AND audit.resource_type = 'membership_transfer' AND audit.resource_id = NEW.id
                          AND audit.details->>'terms_sha256' = 'sha256:' || NEW.terms_sha256
                    )
                THEN
                    RAISE EXCEPTION 'Membership transfer request is unproved' USING ERRCODE = '23514',
                        CONSTRAINT = 'membership_transfer_proof';
                END IF;
                RETURN NEW;
            END IF;
            IF OLD.state <> 'pending' OR NEW.state = 'pending'
                OR to_jsonb(OLD) - ARRAY['state','decided_at','decision_audit_id','destination_membership_id']
                    <> to_jsonb(NEW) - ARRAY['state','decided_at','decision_audit_id','destination_membership_id']
                OR NEW.decided_at NOT BETWEEN greatest(NEW.requested_at, transaction_timestamp()) AND clock_at
                OR NOT EXISTS (
                    SELECT 1 FROM {_AUDIT} audit WHERE audit.id = NEW.decision_audit_id
                      AND audit.actor_type = 'user' AND audit.outcome = 'success'
                      AND audit.resource_type = 'membership_transfer' AND audit.resource_id = NEW.id
                      AND audit.details->>'terms_sha256' = 'sha256:' || NEW.terms_sha256
                      AND ((NEW.state = 'cancelled' AND audit.action = 'membership_transfer.cancelled'
                            AND audit.actor_id = NEW.member_id)
                        OR (NEW.state = 'rejected' AND audit.action = 'membership_transfer.rejected'
                            AND EXISTS (SELECT 1 FROM {_VOTE} vote WHERE vote.transfer_id = NEW.id
                                AND vote.reviewer_id = audit.actor_id AND vote.decision = 'rejected'))
                        OR (NEW.state = 'approved' AND audit.action = 'membership_transfer.approved'
                            AND EXISTS (SELECT 1 FROM {_VOTE} vote WHERE vote.transfer_id = NEW.id
                                AND vote.reviewer_id = audit.actor_id AND vote.decision = 'approved')))
                )
            THEN
                RAISE EXCEPTION 'Membership transfer decision is unproved' USING ERRCODE = '23514',
                   CONSTRAINT = 'membership_transfer_proof';
            END IF;
            IF NEW.state = 'approved' AND (
                NOT uvse_membership_transfer_scope_current(NEW)
                OR uvse_membership_transfer_blocked(NEW)
                OR NOT EXISTS (
                    SELECT 1 FROM {_IDENTITY} member WHERE member.id = NEW.member_id
                      AND member.status = 'active' AND member.activated_at <= clock_at
                )
                OR (SELECT count(*) FROM {_VOTE} vote WHERE vote.transfer_id = NEW.id AND vote.decision = 'approved'
                    AND uvse_membership_transfer_staff(NEW, vote, clock_at)) <> 2
                OR NOT EXISTS (
                    SELECT 1 FROM {_MEMBERSHIP} source
                    JOIN {_MEMBERSHIP} destination ON destination.id = NEW.destination_membership_id
                    WHERE source.id = NEW.source_membership_id AND source.user_id = NEW.member_id
                      AND source.cbo_id = NEW.source_cbo_id AND source.group_id IS NOT DISTINCT FROM NEW.source_group_id
                      AND source.state = 'revoked' AND source.version = NEW.source_version + 1
                      AND source.revoked_at = NEW.decided_at
                      AND destination.user_id = NEW.member_id AND destination.cbo_id = NEW.destination_cbo_id
                      AND destination.state = 'active' AND destination.starts_at = NEW.decided_at
                      AND destination.group_id IS NULL
                )
            ) THEN
                RAISE EXCEPTION 'Membership transfer has no exact approved move' USING ERRCODE = '23514',
                   CONSTRAINT = 'membership_transfer_proof';
            END IF;
            RETURN NEW;
        END;
        $$;
    """)
    for table in (_CASE, _VOTE):
        op.execute(f"""
            CREATE TRIGGER {table}_proof BEFORE INSERT OR UPDATE OR DELETE ON {table}
                FOR EACH ROW EXECUTE FUNCTION uvse_membership_transfer_guard();
            CREATE TRIGGER {table}_retain BEFORE TRUNCATE ON {table}
                FOR EACH STATEMENT EXECUTE FUNCTION uvse_membership_transfer_guard();
        """)


def downgrade() -> None:
    op.execute(f"LOCK TABLE {_INBOX} IN ACCESS EXCLUSIVE MODE")
    kinds = ", ".join(f"'{kind}'" for kind in _NOTICE_KINDS)
    if op.get_bind().scalar(
        sa.text(f"SELECT EXISTS (SELECT 1 FROM {_INBOX} WHERE notice_kind IN ({kinds}))")
    ):
        raise RuntimeError("Retain membership transfer notifications before downgrade")
    previous, operator, terminal = _notice_expression()[1:-1].rpartition(" OR ")
    if not operator or not all(f"'{kind}'" in terminal for kind in _NOTICE_KINDS):
        raise RuntimeError("Membership transfer notice constraint has changed")
    _replace_notice_constraint(previous)
    op.execute(f"""
        LOCK TABLE {_CASE}, {_VOTE} IN ACCESS EXCLUSIVE MODE;
        DO $$ BEGIN
            IF EXISTS (SELECT 1 FROM {_CASE}) THEN
                RAISE EXCEPTION 'Retain membership transfer history before downgrade';
            END IF;
        END $$;
        DROP TRIGGER {_VOTE}_proof ON {_VOTE};
        DROP TRIGGER {_VOTE}_retain ON {_VOTE};
        DROP TRIGGER {_CASE}_proof ON {_CASE};
        DROP TRIGGER {_CASE}_retain ON {_CASE};
        DROP FUNCTION uvse_membership_transfer_guard();
        DROP FUNCTION uvse_membership_transfer_staff({_CASE}, {_VOTE}, timestamptz);
        DROP FUNCTION uvse_membership_transfer_blocked({_CASE});
        DROP FUNCTION uvse_membership_transfer_scope_current({_CASE});
        DROP FUNCTION uvse_membership_transfer_digest(uuid, uuid, uuid, integer, uuid, uuid, uuid, uuid, uuid, uuid);
    """)
    op.drop_table(_VOTE)
    op.drop_table(_CASE)
