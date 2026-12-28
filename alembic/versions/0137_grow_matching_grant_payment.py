"""Sponsor-approved grants can pay once from the dedicated funded matching budget."""

from collections.abc import Sequence
from uuid import UUID

import sqlalchemy as sa

from alembic import op

revision: str = "0137_grow_matching_grant_pay"
down_revision: str | None = "0136_org_savings_wallet_funding"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_APPROVAL = "uvse_finance_grow_matching_grant_approval"
_POSTED = "uvse_finance_grow_matching_grant_settlement"
_BUDGET = "uvse_finance_grow_matching_budget"
_CLAIM = "uvse_finance_grow_matching_claim"
_VERIFICATION = "uvse_finance_grow_matching_verification"
_BATCH = "uvse_finance_journal_batch"
_ENTRY = "uvse_finance_journal_entry"
_FUNDING_SOURCE = "finance.grow.matching.budget_funded"
_GRANT_SOURCE = "finance.grow.matching.grant_paid"


def _ref(name: str, target: str, *, unique: bool = False) -> sa.Column[UUID]:
    return sa.Column(
        name,
        sa.Uuid(),
        sa.ForeignKey(f"{target}.id", ondelete="RESTRICT"),
        nullable=False,
        unique=unique,
    )


def upgrade() -> None:
    op.create_table(
        _APPROVAL,
        sa.Column("id", sa.Uuid(), primary_key=True),
        _ref("claim_id", _CLAIM),
        _ref("budget_id", _BUDGET),
        _ref("verification_audit_id", "uvse_audit_record"),
        _ref("approval_policy_id", "uvse_finance_approval_policy"),
        sa.Column("amount_minor", sa.BigInteger(), nullable=False),
        sa.Column("approval_sha256", sa.String(64), nullable=False, unique=True),
        sa.Column(
            "renewed_from_sha256",
            sa.String(64),
            sa.ForeignKey(f"{_APPROVAL}.approval_sha256", ondelete="RESTRICT"),
            unique=True,
        ),
        _ref("approved_by", "uvse_identity"),
        _ref("approved_assignment_id", "uvse_admin_assignment"),
        sa.Column("approved_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        _ref("audit_id", "uvse_audit_record", unique=True),
        sa.CheckConstraint("amount_minor > 0", name="amount"),
        sa.CheckConstraint("approved_at < expires_at", name="window"),
        sa.CheckConstraint("approval_sha256 ~ '^[a-f0-9]{64}$'", name="approval_digest"),
        sa.UniqueConstraint(
            "id", "claim_id", "budget_id", name="uq_grow_matching_grant_approval_scope"
        ),
    )
    op.create_index("ix_grow_matching_grant_budget", _APPROVAL, ["budget_id", "expires_at"])
    op.create_index("ix_grow_matching_grant_claim", _APPROVAL, ["claim_id", "approved_at"])
    op.create_index(
        "uq_grow_matching_grant_initial",
        _APPROVAL,
        ["claim_id"],
        unique=True,
        postgresql_where=sa.text("renewed_from_sha256 IS NULL"),
    )
    op.create_table(
        _POSTED,
        sa.Column("claim_id", sa.Uuid(), primary_key=True),
        sa.Column("approval_id", sa.Uuid(), nullable=False),
        sa.Column("budget_id", sa.Uuid(), nullable=False),
        _ref("beneficiary_wallet_id", "uvse_finance_wallet"),
        sa.Column("amount_minor", sa.BigInteger(), nullable=False),
        _ref("journal_batch_id", _BATCH, unique=True),
        sa.Column("posted_at", sa.DateTime(timezone=True), nullable=False),
        _ref("audit_id", "uvse_audit_record", unique=True),
        sa.ForeignKeyConstraint(
            ["approval_id", "claim_id", "budget_id"],
            [f"{_APPROVAL}.id", f"{_APPROVAL}.claim_id", f"{_APPROVAL}.budget_id"],
            name="fk_grow_matching_grant_settlement_scope",
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint("amount_minor > 0", name="amount"),
    )
    op.create_index("ix_grow_matching_grant_settlement_budget", _POSTED, ["budget_id", "posted_at"])
    _install_authority()
    _install_posting()


def _install_authority() -> None:
    op.execute(f"""
        CREATE FUNCTION uvse_grow_matching_grant_current(approval {_APPROVAL}) RETURNS boolean
        LANGUAGE sql AS $$
            SELECT EXISTS (
                SELECT 1 FROM {_BUDGET} budget
                JOIN {_CLAIM} claim ON claim.id = approval.claim_id
                JOIN {_VERIFICATION} verification ON verification.claim_id = claim.id
                JOIN uvse_finance_grow_matching_milestone milestone ON milestone.id = claim.milestone_id
                JOIN uvse_finance_grow_program_enrollment enrollment ON enrollment.id = claim.enrollment_id
                JOIN uvse_finance_grow_program_terms_acceptance acceptance ON acceptance.enrollment_id = enrollment.id
                JOIN uvse_membership member ON member.id = claim.membership_id
                JOIN uvse_identity beneficiary ON beneficiary.id = claim.subject_id
                JOIN uvse_identity sponsor_actor ON sponsor_actor.id = approval.approved_by
                JOIN uvse_identity verifier_actor ON verifier_actor.id = verification.verified_by
                JOIN uvse_admin_assignment sponsor_role ON sponsor_role.id = approval.approved_assignment_id
                JOIN uvse_admin_assignment verifier_role ON verifier_role.id = verification.verified_assignment_id
                JOIN uvse_organization cbo ON cbo.id = member.cbo_id
                JOIN uvse_organization branch ON branch.id = cbo.parent_id
                JOIN uvse_organization foundation ON foundation.id = branch.parent_id
                LEFT JOIN uvse_organization member_group ON member_group.id = member.group_id
                JOIN uvse_finance_approval_policy policy ON policy.id = approval.approval_policy_id
                WHERE budget.id = approval.budget_id AND claim.program_id = budget.program_id
                  AND claim.version_id = budget.version_id AND verification.audit_id = approval.verification_audit_id
                  AND verification.decision = 'verified' AND verification.claim_sha256 = claim.claim_sha256
                  AND enrollment.state = 'enrolled' AND enrollment.version_id = claim.version_id
                  AND enrollment.membership_id = claim.membership_id AND enrollment.identity_id = claim.subject_id
                  AND approval.amount_minor <= least(
                      milestone.maximum_award_minor,
                      floor(verification.eligible_minor::numeric * milestone.cap_bps / 10000)
                  )
                  AND member.user_id = beneficiary.id AND beneficiary.status = 'active'
                  AND beneficiary.activated_at <= clock_timestamp()
                  AND member.state = 'active' AND member.starts_at <= clock_timestamp()
                  AND (member.expires_at IS NULL OR member.expires_at > clock_timestamp())
                  AND (member.group_id IS NULL OR (member_group.state = 'active' AND member_group.parent_id = cbo.id))
                  AND cbo.id = claim.review_cbo_id AND cbo.kind = 'cbo' AND cbo.state = 'active'
                  AND branch.kind = 'branch' AND branch.state = 'active'
                  AND foundation.kind = 'foundation' AND foundation.state = 'active'
                  AND budget.sponsor_id IN (branch.id, foundation.id)
                  AND sponsor_role.user_id = sponsor_actor.id AND sponsor_actor.status = 'active'
                  AND sponsor_actor.activated_at <= clock_timestamp()
                  AND sponsor_role.organization_id = budget.sponsor_id
                  AND sponsor_role.scope_kind = budget.sponsor_kind AND sponsor_role.role = budget.sponsor_kind || '_admin'
                  AND sponsor_role.state = 'active' AND sponsor_role.starts_at <= clock_timestamp()
                  AND (sponsor_role.expires_at IS NULL OR sponsor_role.expires_at > clock_timestamp())
                  AND verifier_role.user_id = verifier_actor.id AND verifier_actor.status = 'active'
                  AND verifier_actor.activated_at <= clock_timestamp()
                  AND verifier_role.organization_id = cbo.id AND verifier_role.scope_kind = 'cbo'
                  AND verifier_role.role = 'cbo_admin'
                  AND verifier_role.state = 'active' AND verifier_role.starts_at <= clock_timestamp()
                  AND (verifier_role.expires_at IS NULL OR verifier_role.expires_at > clock_timestamp())
                  AND NOT uvse_finance_group_same_person(approval.approved_by, claim.subject_id)
                  AND NOT uvse_finance_group_same_person(verification.verified_by, claim.subject_id)
                  AND NOT uvse_finance_group_same_person(approval.approved_by, verification.verified_by)
                  AND policy.id = (
                    SELECT latest.id FROM uvse_finance_approval_policy latest
                    WHERE latest.policy_key = 'finance.organization.source_approval'
                      AND latest.state = 'published' AND latest.effective_at <= clock_timestamp()
                    ORDER BY latest.version DESC LIMIT 1
                  )
                  AND approval.expires_at = approval.approved_at + make_interval(secs => policy.approval_ttl_seconds)
                  AND approval.approved_at BETWEEN verification.verified_at AND clock_timestamp()
                  AND approval.expires_at > clock_timestamp()
            )
        $$;

        CREATE FUNCTION uvse_grow_matching_grant_remaining(budget_ref uuid, except_approval uuid) RETURNS numeric
        LANGUAGE sql AS $$
            SELECT coalesce((
                SELECT sum(intent.amount_minor) FROM uvse_finance_grow_matching_budget_posting posting
                JOIN uvse_finance_grow_matching_budget_intent intent ON intent.id = posting.intent_id
                WHERE intent.budget_id = budget_ref
            ), 0) - coalesce((
                SELECT sum(paid.amount_minor) FROM {_POSTED} paid WHERE paid.budget_id = budget_ref
            ), 0) - coalesce((
                SELECT sum(approval.amount_minor) FROM {_APPROVAL} approval
                WHERE approval.budget_id = budget_ref AND approval.expires_at > clock_timestamp()
                  AND approval.id IS DISTINCT FROM except_approval
                  AND NOT EXISTS (SELECT 1 FROM {_POSTED} paid WHERE paid.claim_id = approval.claim_id)
            ), 0)
        $$;

        CREATE FUNCTION uvse_guard_grow_matching_grant_approval() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE
            owner {_BUDGET}%ROWTYPE;
            claim {_CLAIM}%ROWTYPE;
            predecessor {_APPROVAL}%ROWTYPE;
            digest text;
        BEGIN
            IF TG_OP <> 'INSERT' THEN
                RAISE EXCEPTION 'Grow matching grant approvals are immutable' USING ERRCODE = '23514';
            END IF;
            IF current_setting('transaction_isolation') NOT IN ('read committed', 'read uncommitted') THEN
                RAISE EXCEPTION 'Grow matching grant needs current budget visibility' USING ERRCODE = '23514';
            END IF;
            SELECT * INTO STRICT owner FROM {_BUDGET} WHERE id = NEW.budget_id FOR UPDATE;
            SELECT * INTO STRICT claim FROM {_CLAIM} WHERE id = NEW.claim_id;
            PERFORM pg_advisory_xact_lock_shared(438170112);
            SELECT * INTO predecessor FROM {_APPROVAL} approval
                WHERE approval.claim_id = claim.id
                ORDER BY approval.approved_at DESC, approval.id DESC LIMIT 1;
            IF NEW.renewed_from_sha256 IS DISTINCT FROM predecessor.approval_sha256
                OR (predecessor.id IS NOT NULL AND (
                    predecessor.budget_id <> NEW.budget_id OR predecessor.expires_at > NEW.approved_at
                ))
            THEN
                RAISE EXCEPTION 'Grow matching grant renewal requires its expired predecessor'
                    USING ERRCODE = '23514';
            END IF;
            IF NOT uvse_grow_matching_grant_current(NEW)
                OR NOT uvse_grow_matching_budget_chart(owner)
                OR NEW.amount_minor > uvse_grow_matching_grant_remaining(owner.id, NULL)
                OR EXISTS (SELECT 1 FROM {_POSTED} paid WHERE paid.claim_id = claim.id)
                OR EXISTS (
                    SELECT 1 FROM {_APPROVAL} approval WHERE approval.claim_id = claim.id
                        AND approval.expires_at > clock_timestamp()
                )
            THEN
                RAISE EXCEPTION 'Grow matching grant requires current independent approval and funded budget'
                    USING ERRCODE = '23514';
            END IF;
            digest := uvse_grow_matching_digest(ARRAY[
                'uvse.grow.matching.grant.approval.v1', NEW.id::text, claim.claim_sha256,
                NEW.verification_audit_id::text, owner.terms_sha256, NEW.approval_policy_id::text,
                NEW.approved_by::text, NEW.approved_assignment_id::text, NEW.amount_minor::text,
                coalesce(NEW.renewed_from_sha256, '')
            ]);
            IF NEW.approval_sha256 IS DISTINCT FROM digest OR NOT EXISTS (
                SELECT 1 FROM uvse_audit_record audit WHERE audit.id = NEW.audit_id
                  AND audit.action = 'finance.grow.matching.grant_approved' AND audit.outcome = 'success'
                  AND audit.actor_type = 'user' AND audit.actor_id = NEW.approved_by
                  AND audit.resource_type = 'finance_grow_matching_claim' AND audit.resource_id = claim.id
                  AND audit.scope_id = owner.sponsor_id
                  AND audit.details ->> 'terms_sha256' = 'sha256:' || digest
                  AND audit.details -> 'amount_minor' = to_jsonb(NEW.amount_minor)
                  AND audit.details ->> 'assignment_id' = NEW.approved_assignment_id::text
            ) THEN
                RAISE EXCEPTION 'Grow matching grant requires an exact approval audit' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;
    """)
    op.execute(
        f"CREATE TRIGGER grow_matching_grant_approval_guard BEFORE INSERT OR UPDATE OR DELETE ON {_APPROVAL} "
        "FOR EACH ROW EXECUTE FUNCTION uvse_guard_grow_matching_grant_approval()"
    )
    op.execute(
        f"CREATE TRIGGER grow_matching_grant_approval_retained BEFORE TRUNCATE ON {_APPROVAL} "
        "FOR EACH STATEMENT EXECUTE FUNCTION uvse_guard_grow_matching_grant_approval()"
    )


def _install_posting() -> None:
    op.execute(f"""
        CREATE FUNCTION uvse_require_grow_matching_grant_posting(batch_id uuid) RETURNS void LANGUAGE plpgsql AS $$
        DECLARE
            batch {_BATCH}%ROWTYPE;
            paid {_POSTED}%ROWTYPE;
            approval {_APPROVAL}%ROWTYPE;
            owner {_BUDGET}%ROWTYPE;
            claimant uuid;
            beneficiary_ledger uuid;
        BEGIN
            SELECT * INTO STRICT batch FROM {_BATCH} WHERE id = batch_id;
            SELECT * INTO paid FROM {_POSTED} WHERE journal_batch_id = batch_id;
            IF NOT FOUND OR batch.source_type <> '{_GRANT_SOURCE}' OR batch.source_id <> paid.claim_id
                OR batch.audit_record_id <> paid.audit_id OR batch.posted_at <> paid.posted_at
            THEN
                RAISE EXCEPTION 'Grow matching grant journal requires its exact settlement receipt'
                    USING ERRCODE = '23514';
            END IF;
            SELECT * INTO STRICT owner FROM {_BUDGET} WHERE id = paid.budget_id FOR UPDATE;
            SELECT * INTO STRICT approval FROM {_APPROVAL} WHERE id = paid.approval_id;
            SELECT subject_id INTO STRICT claimant FROM {_CLAIM} WHERE id = paid.claim_id;
            SELECT wallet.ledger_account_id INTO beneficiary_ledger FROM uvse_finance_wallet wallet
            JOIN uvse_finance_account account ON account.id = wallet.ledger_account_id
            WHERE wallet.id = paid.beneficiary_wallet_id AND wallet.identity_id = claimant
              AND wallet.organization_id IS NULL AND wallet.purpose = 'personal' AND wallet.currency = 'KES'
              AND account.code = concat_ws(chr(58), 'wallet', 'identity', claimant::text, 'personal')
              AND account.account_type = 'liability' AND account.normal_side = 'credit' AND account.currency = 'KES';
            IF paid.amount_minor <> approval.amount_minor OR beneficiary_ledger IS NULL
                OR (SELECT count(*) FROM {_ENTRY} entry WHERE entry.journal_batch_id = batch.id) <> 2
                OR NOT EXISTS (
                    SELECT 1 FROM {_ENTRY} entry WHERE entry.journal_batch_id = batch.id
                      AND entry.account_id = owner.ledger_account_id AND entry.direction = 'debit'
                      AND entry.amount_minor = paid.amount_minor
                )
                OR NOT EXISTS (
                    SELECT 1 FROM {_ENTRY} entry WHERE entry.journal_batch_id = batch.id
                      AND entry.account_id = beneficiary_ledger AND entry.direction = 'credit'
                      AND entry.amount_minor = paid.amount_minor
                )
            THEN
                RAISE EXCEPTION 'Grow matching grant journal requires its exact debit and credit'
                    USING ERRCODE = '23514';
            END IF;
        END;
        $$;

        CREATE FUNCTION uvse_guard_grow_matching_grant_posting() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE
            owner {_BUDGET}%ROWTYPE;
            approval {_APPROVAL}%ROWTYPE;
        BEGIN
            IF TG_OP <> 'INSERT' THEN
                RAISE EXCEPTION 'Grow matching grant receipts are immutable' USING ERRCODE = '23514';
            END IF;
            IF current_setting('transaction_isolation') NOT IN ('read committed', 'read uncommitted') THEN
                RAISE EXCEPTION 'Grow matching grant needs current custody visibility' USING ERRCODE = '23514';
            END IF;
            SELECT * INTO STRICT owner FROM {_BUDGET} WHERE id = NEW.budget_id FOR UPDATE;
            SELECT * INTO STRICT approval FROM {_APPROVAL} WHERE id = NEW.approval_id;
            PERFORM pg_advisory_xact_lock_shared(438170112);
            IF NEW.posted_at > clock_timestamp() OR NEW.posted_at < approval.approved_at
                OR NOT uvse_grow_matching_grant_current(approval)
                OR NOT uvse_grow_matching_budget_chart(owner)
                OR NEW.amount_minor > uvse_grow_matching_grant_remaining(owner.id, approval.id)
                OR NOT EXISTS (
                    SELECT 1 FROM uvse_finance_wallet wallet
                    JOIN uvse_finance_account account ON account.id = wallet.ledger_account_id
                    WHERE wallet.id = NEW.beneficiary_wallet_id AND wallet.state = 'active' AND account.state = 'active'
                )
                OR NOT EXISTS (
                    SELECT 1 FROM uvse_audit_record audit
                    WHERE audit.id = NEW.audit_id
                      AND audit.action = 'finance.grow.matching.grant_paid' AND audit.outcome = 'success'
                      AND audit.actor_type = 'user' AND audit.actor_id = approval.approved_by
                      AND audit.resource_type = 'finance_grow_matching_claim' AND audit.resource_id = NEW.claim_id
                      AND audit.scope_id = owner.sponsor_id
                      AND audit.details ->> 'terms_sha256' = 'sha256:' || approval.approval_sha256
                      AND audit.details -> 'amount_minor' = to_jsonb(NEW.amount_minor)
                      AND audit.details ->> 'assignment_id' = approval.approved_assignment_id::text
                )
            THEN
                RAISE EXCEPTION 'Grow matching grant posting requires current approved funded authority'
                    USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;

        CREATE FUNCTION uvse_guard_grow_matching_grant_journal() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE
            batch {_BATCH}%ROWTYPE;
        BEGIN
            IF TG_TABLE_NAME = '{_BATCH}' THEN
                PERFORM uvse_require_grow_matching_grant_posting(NEW.id);
            ELSIF TG_TABLE_NAME = '{_POSTED}' THEN
                PERFORM uvse_require_grow_matching_grant_posting(NEW.journal_batch_id);
            ELSE
                SELECT * INTO STRICT batch FROM {_BATCH} WHERE id = NEW.journal_batch_id;
                IF batch.source_type = '{_FUNDING_SOURCE}' THEN
                    PERFORM uvse_require_grow_matching_budget_posting(batch.id);
                ELSIF batch.source_type = '{_GRANT_SOURCE}' THEN
                    PERFORM uvse_require_grow_matching_grant_posting(batch.id);
                ELSIF EXISTS (
                    SELECT 1 FROM uvse_finance_account chart
                    WHERE chart.id = NEW.account_id AND chart.code LIKE 'finance:grow:matching:budget:%'
                ) THEN
                    RAISE EXCEPTION 'Grow matching budget custody requires a governed journal'
                        USING ERRCODE = '23514';
                END IF;
            END IF;
            RETURN NEW;
        END;
        $$;
    """)
    op.execute(f"DROP TRIGGER grow_matching_entry_proof ON {_ENTRY}")
    for table, trigger, check in (
        (_ENTRY, "grow_matching_entry_proof", ""),
        (_BATCH, "grow_matching_grant_batch_proof", f"WHEN (NEW.source_type = '{_GRANT_SOURCE}') "),
        (_POSTED, "grow_matching_grant_receipt_proof", ""),
    ):
        op.execute(
            f"CREATE CONSTRAINT TRIGGER {trigger} AFTER INSERT ON {table} "
            f"DEFERRABLE INITIALLY DEFERRED FOR EACH ROW {check}"
            "EXECUTE FUNCTION uvse_guard_grow_matching_grant_journal()"
        )
    op.execute(
        f"CREATE TRIGGER grow_matching_grant_posting_guard BEFORE INSERT OR UPDATE OR DELETE ON {_POSTED} "
        "FOR EACH ROW EXECUTE FUNCTION uvse_guard_grow_matching_grant_posting()"
    )
    op.execute(
        f"CREATE TRIGGER grow_matching_grant_posting_retained BEFORE TRUNCATE ON {_POSTED} "
        "FOR EACH STATEMENT EXECUTE FUNCTION uvse_guard_grow_matching_grant_posting()"
    )


def downgrade() -> None:
    op.execute(f"LOCK TABLE {_APPROVAL}, {_POSTED} IN ACCESS EXCLUSIVE MODE")
    if op.get_bind().scalar(
        sa.text(f"SELECT EXISTS (SELECT 1 FROM {_APPROVAL}) OR EXISTS (SELECT 1 FROM {_POSTED})")
    ):
        raise RuntimeError("Grow matching grant evidence must be retained")
    op.execute(f"DROP TRIGGER grow_matching_grant_batch_proof ON {_BATCH}")
    op.execute(f"DROP TRIGGER grow_matching_entry_proof ON {_ENTRY}")
    op.execute(
        f"CREATE CONSTRAINT TRIGGER grow_matching_entry_proof AFTER INSERT ON {_ENTRY} "
        "DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION uvse_guard_grow_matching_budget_journal()"
    )
    op.execute(f"DROP FUNCTION uvse_grow_matching_grant_current({_APPROVAL})")
    op.drop_table(_POSTED)
    op.drop_table(_APPROVAL)
    for signature in (
        "uvse_guard_grow_matching_grant_journal()",
        "uvse_guard_grow_matching_grant_posting()",
        "uvse_require_grow_matching_grant_posting(uuid)",
        "uvse_guard_grow_matching_grant_approval()",
        "uvse_grow_matching_grant_remaining(uuid, uuid)",
    ):
        op.execute(f"DROP FUNCTION {signature}")
