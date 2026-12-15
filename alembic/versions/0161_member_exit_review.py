"""Retain scoped voluntary exit requests and independent review evidence."""

from collections.abc import Sequence
from uuid import UUID

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import ARRAY

from alembic import op

revision: str = "0161_member_exit_review"
down_revision: str | None = "0159_goal_exception_portability"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_CASE = "uvse_finance_member_exit_case"
_REVIEW = "uvse_finance_member_exit_review"


def _ref(
    name: str, target: str, *, primary: bool = False, optional: bool = False
) -> sa.Column[UUID]:
    return sa.Column(
        name,
        sa.Uuid(),
        sa.ForeignKey(target, ondelete="RESTRICT"),
        nullable=optional,
        primary_key=primary,
    )


def upgrade() -> None:
    op.create_table(
        _CASE,
        sa.Column("id", sa.Uuid(), primary_key=True),
        _ref("member_id", "uvse_identity.id"),
        _ref("membership_id", "uvse_membership.id"),
        sa.Column("membership_version", sa.Integer(), nullable=False),
        sa.Column("checklist_nonce", sa.Uuid(), nullable=False),
        _ref("branch_id", "uvse_organization.id"),
        _ref("foundation_id", "uvse_organization.id"),
        _ref("session_id", "uvse_session.id"),
        _ref("audit_id", "uvse_audit_record.id"),
        sa.Column("requested_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("audit_id"),
        sa.CheckConstraint("membership_version > 0", name="membership_version"),
    )
    op.create_index("ix_member_exit_owner", _CASE, ["member_id", "id"])
    op.create_index("ix_member_exit_membership", _CASE, ["membership_id", "membership_version"])
    op.create_index("ix_member_exit_branch", _CASE, ["branch_id", "foundation_id", "id"])
    op.create_table(
        _REVIEW,
        _ref("case_id", f"{_CASE}.id", primary=True),
        sa.Column("number", sa.Integer(), primary_key=True),
        sa.Column("outcome", sa.String(24), nullable=False),
        sa.Column("blockers", ARRAY(sa.String(48)), nullable=False),
        sa.Column("checklist_sha256", sa.String(64), nullable=False),
        _ref("actor_id", "uvse_identity.id"),
        _ref("assignment_id", "uvse_admin_assignment.id", optional=True),
        _ref("session_id", "uvse_session.id"),
        _ref("audit_id", "uvse_audit_record.id"),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("number > 0", name="number"),
        sa.CheckConstraint("checklist_sha256 ~ '^[0-9a-f]{64}$'", name="digest"),
        sa.CheckConstraint(
            "(outcome = 'resolution_required' AND assignment_id IS NOT NULL AND cardinality(blockers) > 0) OR "
            "(outcome = 'reviewed_clear' AND assignment_id IS NOT NULL AND cardinality(blockers) = 0) OR "
            "(outcome = 'withdrawn' AND assignment_id IS NULL AND cardinality(blockers) = 0)",
            name="outcome",
        ),
        sa.UniqueConstraint("audit_id"),
    )
    _install_guard()


def _install_guard() -> None:
    op.execute(f"""
        CREATE FUNCTION uvse_member_exit_scope(
            member_ref uuid, membership_ref uuid, version_ref integer,
            branch_ref uuid, foundation_ref uuid, checked_at timestamptz
        ) RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT EXISTS (
                SELECT 1 FROM uvse_membership m
                JOIN uvse_identity i ON i.id = m.user_id
                JOIN uvse_organization cbo ON cbo.id = m.cbo_id
                JOIN uvse_organization branch ON branch.id = cbo.parent_id
                JOIN uvse_organization foundation ON foundation.id = branch.parent_id
                LEFT JOIN uvse_organization member_group ON member_group.id = m.group_id
                WHERE m.id = membership_ref AND m.user_id = member_ref AND m.version = version_ref
                  AND m.state = 'active' AND m.starts_at <= checked_at
                  AND (m.expires_at IS NULL OR m.expires_at > checked_at)
                  AND i.status = 'active' AND i.activated_at <= checked_at
                  AND cbo.kind = 'cbo' AND cbo.state = 'active'
                  AND branch.id = branch_ref AND branch.kind = 'branch' AND branch.state = 'active'
                  AND foundation.id = foundation_ref AND foundation.kind = 'foundation'
                  AND foundation.state = 'active'
                  AND (m.group_id IS NULL OR (member_group.kind = 'group'
                      AND member_group.parent_id = cbo.id AND member_group.state = 'active'))
            )
        $$;

        CREATE FUNCTION uvse_member_exit_checklist_digest(case_ref uuid, nonce_ref uuid, number_ref integer, blockers_ref text[])
        RETURNS text LANGUAGE sql IMMUTABLE AS $$
            SELECT encode(sha256(convert_to(jsonb_build_array(
                'uvse.finance.member_exit.checklist.v1', case_ref, nonce_ref, number_ref, blockers_ref
            )::text, 'UTF8')), 'hex')
        $$;

        CREATE FUNCTION uvse_guard_member_exit_evidence() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE exit_case {_CASE}%ROWTYPE; latest {_REVIEW}%ROWTYPE; checked_at timestamptz;
            action_ref text; actor_ref uuid; stored_at timestamptz; state_ref text; digest_ref text;
            binding_ok boolean;
        BEGIN
            IF TG_OP <> 'INSERT' THEN
                RAISE EXCEPTION 'Voluntary exit evidence is immutable' USING ERRCODE = '23514';
            END IF;
            IF current_setting('transaction_isolation') NOT IN ('read committed', 'read uncommitted') THEN
                RAISE EXCEPTION 'Voluntary exit evidence requires a current snapshot'
                    USING ERRCODE = '23514', CONSTRAINT = 'member_exit_evidence_proof';
            END IF;

            IF TG_TABLE_NAME = '{_CASE}' THEN
                exit_case := NEW;
                actor_ref := exit_case.member_id;
                action_ref := 'finance.member_exit.requested';
                state_ref := 'awaiting_review';
                stored_at := exit_case.requested_at;
            ELSE
                SELECT * INTO exit_case FROM {_CASE} WHERE id = NEW.case_id FOR UPDATE;
                SELECT * INTO latest FROM {_REVIEW} WHERE case_id = NEW.case_id ORDER BY number DESC LIMIT 1;
                actor_ref := NEW.actor_id;
                stored_at := NEW.decided_at;
                state_ref := NEW.outcome;
                action_ref := CASE WHEN NEW.outcome = 'withdrawn' THEN 'finance.member_exit.withdrawn'
                              ELSE 'finance.member_exit.reviewed' END;
                digest_ref := NEW.checklist_sha256;
                IF NEW.number <> coalesce(latest.number, 0) + 1 OR latest.outcome = 'withdrawn'
                    OR digest_ref IS DISTINCT FROM uvse_member_exit_checklist_digest(
                        exit_case.id, exit_case.checklist_nonce, NEW.number, NEW.blockers::text[])
                THEN RAISE EXCEPTION 'Voluntary exit review does not match the case sequence'
                    USING ERRCODE = '23514', CONSTRAINT = 'member_exit_evidence_proof'; END IF;
            END IF;
            PERFORM id FROM uvse_identity WHERE id IN (actor_ref, exit_case.member_id) ORDER BY id FOR UPDATE;
            checked_at := clock_timestamp();

            IF TG_TABLE_NAME = '{_CASE}' AND EXISTS (
                SELECT 1 FROM {_CASE} previous WHERE previous.membership_id = exit_case.membership_id
                    AND previous.membership_version = exit_case.membership_version AND NOT EXISTS (
                        SELECT 1 FROM {_REVIEW} review WHERE review.case_id = previous.id AND review.outcome = 'withdrawn'
                    )
            ) THEN RAISE EXCEPTION 'An active voluntary exit case already exists'
                USING ERRCODE = '23514', CONSTRAINT = 'member_exit_evidence_proof'; END IF;

            IF TG_TABLE_NAME = '{_CASE}' OR state_ref = 'withdrawn' THEN
                binding_ok := actor_ref = exit_case.member_id AND uvse_mgr_cbo_guarantee_step_up(
                    NEW.session_id, actor_ref, 'client', exit_case.membership_id, checked_at
                );
            ELSE
                binding_ok := NOT uvse_finance_group_same_person(actor_ref, exit_case.member_id)
                    AND uvse_share_capital_issuer_staff(
                        NEW.assignment_id, actor_ref, exit_case.branch_id, 'branch_admin', checked_at
                    ) AND uvse_mgr_cbo_guarantee_step_up(
                        NEW.session_id, actor_ref, 'admin', NEW.assignment_id, checked_at
                    );
            END IF;
            IF NOT coalesce(binding_ok, false)
                OR stored_at NOT BETWEEN greatest(exit_case.requested_at, transaction_timestamp()) AND checked_at
                OR NOT uvse_member_exit_scope(
                    exit_case.member_id, exit_case.membership_id, exit_case.membership_version,
                    exit_case.branch_id, exit_case.foundation_id, checked_at
                )
                OR NOT EXISTS (
                    SELECT 1 FROM uvse_audit_record audit
                    WHERE audit.id = NEW.audit_id AND audit.actor_id = actor_ref AND audit.actor_type = 'user'
                      AND audit.action = action_ref AND audit.outcome = 'success'
                      AND audit.resource_type = 'finance_member_exit_case' AND audit.resource_id = exit_case.id
                      AND audit.scope_id IS NULL AND audit.details->>'state' = state_ref
                      AND audit.details->>'terms_sha256' IS NOT DISTINCT FROM ('sha256:' || digest_ref)
                )
            THEN RAISE EXCEPTION 'Voluntary exit evidence lacks current authority or audit'
                USING ERRCODE = '23514', CONSTRAINT = 'member_exit_evidence_proof'; END IF;
            RETURN NEW;
        END;
        $$;
    """)
    for table in (_CASE, _REVIEW):
        op.execute(f"""
            CREATE TRIGGER member_exit_evidence_proof BEFORE INSERT OR UPDATE OR DELETE ON {table}
                FOR EACH ROW EXECUTE FUNCTION uvse_guard_member_exit_evidence();
            CREATE TRIGGER member_exit_evidence_retain BEFORE TRUNCATE ON {table}
                FOR EACH STATEMENT EXECUTE FUNCTION uvse_guard_member_exit_evidence();
        """)


def downgrade() -> None:
    op.execute(f"LOCK TABLE {_CASE}, {_REVIEW} IN ACCESS EXCLUSIVE MODE")
    if op.get_bind().scalar(sa.text(f"SELECT EXISTS (SELECT 1 FROM {_CASE})")):
        raise RuntimeError("Retain voluntary member exit evidence before downgrade")
    op.drop_table(_REVIEW)
    op.drop_table(_CASE)
    op.execute("DROP FUNCTION uvse_guard_member_exit_evidence()")
    op.execute("DROP FUNCTION uvse_member_exit_scope(uuid,uuid,integer,uuid,uuid,timestamptz)")
    op.execute("DROP FUNCTION uvse_member_exit_checklist_digest(uuid,uuid,integer,text[])")
