"""Retain private synthetic succession intake and independent evidence decisions."""

from collections.abc import Sequence
from uuid import UUID

import sqlalchemy as sa

from alembic import op

revision: str = "0157_sandbox_succession_intake"
down_revision: str | None = "0156_membership_transfer"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_CLAIM = "uvse_finance_succession_claim"
_DECISION = "uvse_finance_succession_decision"
_POSTING = "uvse_finance_member_transfer_posting"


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
        _CLAIM,
        sa.Column("id", sa.Uuid(), primary_key=True),
        _ref("posting_id", f"{_POSTING}.allocation_id", optional=True),
        _ref(
            "confirmed_purchase_id",
            "uvse_finance_share_capital_issuance_confirmation.purchase_id",
            optional=True,
        ),
        _ref("membership_id", "uvse_membership.id"),
        _ref("subject_id", "uvse_identity.id"),
        _ref("branch_id", "uvse_organization.id"),
        _ref("foundation_id", "uvse_organization.id"),
        sa.Column("evidence_id", sa.Uuid(), nullable=False),
        sa.Column("evidence_sha256", sa.String(64), nullable=False),
        sa.Column("terms_sha256", sa.String(64), nullable=False),
        _ref("opened_by", "uvse_identity.id"),
        _ref("assignment_id", "uvse_admin_assignment.id"),
        _ref("session_id", "uvse_session.id"),
        _ref("audit_id", "uvse_audit_record.id"),
        sa.Column("opened_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("evidence_sha256 ~ '^[0-9a-f]{64}$'", name="evidence_digest"),
        sa.CheckConstraint("terms_sha256 ~ '^[0-9a-f]{64}$'", name="terms_digest"),
        sa.CheckConstraint(
            "num_nonnulls(posting_id, confirmed_purchase_id) = 1", name="source_proof"
        ),
        sa.UniqueConstraint("audit_id"),
        sa.UniqueConstraint(
            "membership_id", "evidence_id", name="uq_succession_membership_evidence"
        ),
    )
    op.create_index("ix_succession_claim_custody", _CLAIM, ["branch_id", "foundation_id", "id"])
    op.create_table(
        _DECISION,
        _ref("claim_id", f"{_CLAIM}.id", primary=True),
        sa.Column("lane", sa.String(12), primary_key=True),
        sa.Column("outcome", sa.String(24), nullable=False),
        sa.Column("terms_sha256", sa.String(64), nullable=False),
        _ref("reviewer_id", "uvse_identity.id"),
        _ref("assignment_id", "uvse_admin_assignment.id"),
        _ref("session_id", "uvse_session.id"),
        _ref("audit_id", "uvse_audit_record.id"),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "(lane = 'branch' AND outcome IN ('verified','unable_to_verify')) "
            "OR (lane = 'foundation' AND outcome IN "
            "('evidence_reviewed','insufficient_evidence','needs_legal_review'))",
            name="lane_outcome",
        ),
        sa.CheckConstraint("terms_sha256 ~ '^[0-9a-f]{64}$'", name="terms_digest"),
        sa.UniqueConstraint("audit_id"),
    )
    _install_proof()


def _install_proof() -> None:
    op.execute(f"""
        CREATE FUNCTION uvse_succession_subject(
            posting_ref uuid, purchase_ref uuid, member_ref uuid,
            branch_ref uuid, foundation_ref uuid, checked_at timestamptz
        ) RETURNS uuid LANGUAGE sql STABLE AS $$
            SELECT member.user_id FROM {_POSTING} posting
            JOIN uvse_membership member ON member.id = member_ref
            JOIN uvse_finance_journal_batch journal ON journal.id = posting.original_batch_id
            WHERE purchase_ref IS NULL AND posting.allocation_id = posting_ref
              AND posting.foundation_id = foundation_ref
              AND posting.settled_at <= checked_at AND journal.state = 'posted'
              AND journal.source_type = 'finance.transfer' AND journal.source_id = posting.transfer_id
              AND posting.journal_entry_count = (
                  SELECT count(*) FROM uvse_finance_journal_entry entry
                  WHERE entry.journal_batch_id = journal.id
              )
              AND (
                  (posting.sender_membership_id = member.id AND posting.sender_id = member.user_id
                    AND posting.sender_branch_id = branch_ref)
                  OR (posting.recipient_membership_id = member.id AND posting.recipient_id = member.user_id
                    AND posting.recipient_branch_id = branch_ref)
              )
            UNION ALL
            SELECT purchase.member_identity_id
            FROM uvse_finance_share_capital_issuance_confirmation confirmed
            JOIN uvse_finance_share_capital_issuance issued ON issued.purchase_id = confirmed.purchase_id
              AND issued.proposal_revision = confirmed.proposal_revision
            JOIN uvse_finance_share_capital_issuer_terms terms ON terms.id = issued.issuer_terms_id
            JOIN uvse_finance_share_capital_purchase purchase ON purchase.id = confirmed.purchase_id
            JOIN uvse_finance_journal_batch journal ON journal.id = purchase.journal_batch_id
            WHERE posting_ref IS NULL AND purchase.id = purchase_ref AND purchase.membership_id = member_ref
              AND terms.issuer_id = foundation_ref AND terms.custody_branch_id = branch_ref
              AND purchase.branch_organization_id = branch_ref AND journal.state = 'posted'
              AND confirmed.confirmed_at <= checked_at AND issued.issued_at <= checked_at
              AND confirmed.terms_sha256 = issued.terms_sha256
        $$;

        CREATE FUNCTION uvse_succession_digest(
            claim_ref uuid, posting_ref uuid, purchase_ref uuid, member_ref uuid, subject_ref uuid,
            branch_ref uuid, foundation_ref uuid, evidence_ref uuid, evidence_digest text
        ) RETURNS text LANGUAGE sql IMMUTABLE AS $$
            SELECT encode(sha256(convert_to(jsonb_build_array(
                'uvse.succession.sandbox_claim.v1', claim_ref, posting_ref, purchase_ref, member_ref, subject_ref,
                branch_ref, foundation_ref, evidence_ref, evidence_digest
            )::text, 'UTF8')), 'hex')
        $$;

        CREATE FUNCTION uvse_guard_succession_claim() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE claim {_CLAIM}%ROWTYPE; verified {_DECISION}%ROWTYPE;
            clock_at timestamptz; original_foundation uuid; actor_ref uuid;
            assignment_ref uuid; login_ref uuid; audit_ref uuid; scope_ref uuid; role_ref text;
            action_ref text; outcome_ref text; recorded_at timestamptz;
        BEGIN
            IF current_setting('transaction_isolation') NOT IN ('read committed', 'read uncommitted') THEN
                RAISE EXCEPTION 'Succession evidence requires a current database snapshot'
                    USING ERRCODE = '23514', CONSTRAINT = 'succession_evidence_proof';
            END IF;
            IF TG_TABLE_NAME = '{_CLAIM}' THEN
                claim := NEW;
                actor_ref := NEW.opened_by;
                action_ref := 'finance.succession.claim_opened';
                outcome_ref := 'opened';
                recorded_at := NEW.opened_at;
                scope_ref := claim.branch_id;
                role_ref := 'branch_admin';
            ELSE
                SELECT * INTO claim FROM {_CLAIM} WHERE id = NEW.claim_id;
                actor_ref := NEW.reviewer_id;
                outcome_ref := NEW.outcome;
                recorded_at := NEW.decided_at;
                IF NEW.lane = 'branch' THEN
                    scope_ref := claim.branch_id;
                    role_ref := 'branch_admin';
                    action_ref := 'finance.succession.branch_evidence_recorded';
                ELSE
                    scope_ref := claim.foundation_id;
                    role_ref := 'foundation_admin';
                    action_ref := 'finance.succession.foundation_evidence_reviewed';
                END IF;
                IF NEW.terms_sha256 IS DISTINCT FROM claim.terms_sha256 THEN
                    RAISE EXCEPTION 'Succession decision does not match the exact claim'
                        USING ERRCODE = '23514', CONSTRAINT = 'succession_evidence_proof';
                END IF;
            END IF;

            assignment_ref := NEW.assignment_id;
            login_ref := NEW.session_id;
            audit_ref := NEW.audit_id;
            SELECT branch.parent_id INTO original_foundation FROM uvse_organization branch
            JOIN uvse_organization foundation ON foundation.id = branch.parent_id
            WHERE branch.id = claim.branch_id AND branch.kind = 'branch' AND branch.state = 'active'
              AND foundation.kind = 'foundation' AND foundation.state = 'active'
            FOR SHARE OF branch, foundation;
            IF TG_TABLE_NAME = '{_DECISION}' THEN
                PERFORM id FROM {_CLAIM} WHERE id = claim.id FOR UPDATE;
            END IF;
            IF role_ref = 'foundation_admin' THEN
                SELECT * INTO verified FROM {_DECISION} WHERE claim_id = claim.id AND lane = 'branch';
            END IF;
            PERFORM id FROM uvse_identity WHERE id IN (
                actor_ref, claim.subject_id, verified.reviewer_id,
                CASE WHEN role_ref = 'foundation_admin' THEN claim.opened_by END
            ) ORDER BY id FOR UPDATE;
            clock_at := clock_timestamp();
            IF claim.id IS NULL OR original_foundation IS DISTINCT FROM claim.foundation_id
                OR recorded_at < greatest(claim.opened_at, transaction_timestamp()) OR recorded_at > clock_at
                OR uvse_succession_subject(
                    claim.posting_id, claim.confirmed_purchase_id, claim.membership_id,
                    claim.branch_id, claim.foundation_id, clock_at
                ) IS DISTINCT FROM claim.subject_id
                OR claim.terms_sha256 IS DISTINCT FROM uvse_succession_digest(
                    claim.id, claim.posting_id, claim.confirmed_purchase_id, claim.membership_id, claim.subject_id,
                    claim.branch_id, claim.foundation_id, claim.evidence_id, claim.evidence_sha256)
                OR uvse_finance_group_same_person(actor_ref, claim.subject_id)
                OR (role_ref = 'foundation_admin' AND (
                    verified.claim_id IS NULL OR recorded_at < verified.decided_at
                    OR (outcome_ref = 'evidence_reviewed' AND verified.outcome <> 'verified')
                    OR uvse_finance_group_same_person(actor_ref, claim.opened_by)
                    OR uvse_finance_group_same_person(actor_ref, verified.reviewer_id)
                ))
                OR NOT uvse_share_capital_issuer_staff(
                    assignment_ref, actor_ref, scope_ref, role_ref, clock_at)
                OR NOT uvse_mgr_cbo_guarantee_step_up(login_ref, actor_ref, 'admin', assignment_ref, clock_at)
                OR NOT EXISTS (
                    SELECT 1 FROM uvse_audit_record audit WHERE audit.id = audit_ref
                      AND audit.actor_id = actor_ref AND audit.actor_type = 'user' AND audit.outcome = 'success'
                      AND audit.action = action_ref AND audit.resource_type = 'finance_succession_claim'
                      AND audit.resource_id = claim.id AND audit.scope_id = claim.branch_id
                      AND audit.details->>'terms_sha256' = 'sha256:' || claim.terms_sha256
                      AND audit.details->>'outcome' = outcome_ref
                      AND audit.details->>'assignment_id' = assignment_ref::text
                )
            THEN RAISE EXCEPTION 'Unproved sandbox succession case or evidence decision'
                USING ERRCODE = '23514', CONSTRAINT = 'succession_evidence_proof'; END IF;
            RETURN NEW;
        END;
        $$;

        CREATE FUNCTION uvse_guard_succession_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            RAISE EXCEPTION 'Succession evidence is immutable' USING ERRCODE = '23514';
        END;
        $$;
    """)
    for table in (_CLAIM, _DECISION):
        op.execute(f"""
            CREATE TRIGGER succession_evidence_proof BEFORE INSERT ON {table}
                FOR EACH ROW EXECUTE FUNCTION uvse_guard_succession_claim();
            CREATE TRIGGER succession_evidence_immutable BEFORE UPDATE OR DELETE ON {table}
                FOR EACH ROW EXECUTE FUNCTION uvse_guard_succession_immutable();
            CREATE TRIGGER succession_evidence_retain BEFORE TRUNCATE ON {table}
                FOR EACH STATEMENT EXECUTE FUNCTION uvse_guard_succession_immutable();
        """)


def downgrade() -> None:
    op.execute(f"LOCK TABLE {_CLAIM}, {_DECISION} IN ACCESS EXCLUSIVE MODE")
    if op.get_bind().scalar(sa.text(f"SELECT EXISTS (SELECT 1 FROM {_CLAIM})")):
        raise RuntimeError("Succession evidence must be retained before downgrade.")
    op.drop_table(_DECISION)
    op.drop_table(_CLAIM)
    op.execute("DROP FUNCTION uvse_guard_succession_immutable()")
    op.execute("DROP FUNCTION uvse_guard_succession_claim()")
    op.execute("DROP FUNCTION uvse_succession_digest(uuid,uuid,uuid,uuid,uuid,uuid,uuid,uuid,text)")
    op.execute("DROP FUNCTION uvse_succession_subject(uuid,uuid,uuid,uuid,uuid,timestamptz)")
