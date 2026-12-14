"""Retain versioned Grow matching milestones and independent CBO verification evidence."""

from collections.abc import Sequence
from uuid import UUID

import sqlalchemy as sa

from alembic import op

revision: str = "0132_grow_matching_evidence"
down_revision: str | None = "0131_welfare_wallet_funding"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_MILESTONE = "uvse_finance_grow_matching_milestone"
_CLAIM = "uvse_finance_grow_matching_claim"
_VERIFICATION = "uvse_finance_grow_matching_verification"


def _ref(name: str, table: str, *, unique: bool = False, primary: bool = False) -> sa.Column[UUID]:
    return sa.Column(
        name,
        sa.Uuid(),
        sa.ForeignKey(f"{table}.id", ondelete="RESTRICT"),
        nullable=False,
        unique=unique,
        primary_key=primary,
    )


def upgrade() -> None:
    op.create_table(
        _MILESTONE,
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("program_id", sa.Uuid(), nullable=False),
        sa.Column("version_id", sa.Uuid(), nullable=False),
        sa.Column("code", sa.String(40), nullable=False),
        sa.Column("opens_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("closes_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("cap_bps", sa.Integer(), nullable=False),
        sa.Column("maximum_award_minor", sa.BigInteger(), nullable=False),
        sa.Column("terms_sha256", sa.String(64), nullable=False),
        _ref("approved_by", "uvse_identity"),
        _ref("approved_assignment_id", "uvse_admin_assignment"),
        sa.Column("approved_at", sa.DateTime(timezone=True), nullable=False),
        _ref("audit_id", "uvse_audit_record", unique=True),
        sa.ForeignKeyConstraint(
            ["version_id", "program_id"],
            [
                "uvse_finance_grow_program_version.id",
                "uvse_finance_grow_program_version.program_id",
            ],
            name="fk_grow_matching_milestone_version",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint(
            "program_id", "version_id", "code", name="uq_grow_matching_milestone_code"
        ),
        sa.UniqueConstraint(
            "id", "program_id", "version_id", name="uq_grow_matching_milestone_scope"
        ),
        sa.CheckConstraint("code ~ '^[a-z][a-z0-9_-]{1,39}$'", name="code"),
        sa.CheckConstraint("opens_at < closes_at", name="window"),
        sa.CheckConstraint("cap_bps BETWEEN 1 AND 10000", name="matching_cap"),
        sa.CheckConstraint("maximum_award_minor > 0", name="award_cap"),
        sa.CheckConstraint("terms_sha256 ~ '^[a-f0-9]{64}$'", name="terms_digest"),
    )
    op.create_table(
        _CLAIM,
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("milestone_id", sa.Uuid(), nullable=False),
        sa.Column("program_id", sa.Uuid(), nullable=False),
        sa.Column("version_id", sa.Uuid(), nullable=False),
        sa.Column("enrollment_id", sa.Uuid(), nullable=False),
        sa.Column("subject_id", sa.Uuid(), nullable=False),
        sa.Column("membership_id", sa.Uuid(), nullable=False),
        _ref("review_cbo_id", "uvse_organization"),
        sa.Column("expense_minor", sa.BigInteger(), nullable=False),
        sa.Column("evidence_id", sa.Uuid(), nullable=False),
        sa.Column("evidence_sha256", sa.String(64), nullable=False),
        sa.Column("claim_sha256", sa.String(64), nullable=False),
        sa.Column("submitted_at", sa.DateTime(timezone=True), nullable=False),
        _ref("audit_id", "uvse_audit_record", unique=True),
        sa.ForeignKeyConstraint(
            ["milestone_id", "program_id", "version_id"],
            [f"{_MILESTONE}.id", f"{_MILESTONE}.program_id", f"{_MILESTONE}.version_id"],
            name="fk_grow_matching_claim_milestone",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["enrollment_id", "program_id", "version_id", "subject_id", "membership_id"],
            [
                "uvse_finance_grow_program_enrollment.id",
                "uvse_finance_grow_program_enrollment.program_id",
                "uvse_finance_grow_program_enrollment.version_id",
                "uvse_finance_grow_program_enrollment.identity_id",
                "uvse_finance_grow_program_enrollment.membership_id",
            ],
            name="fk_grow_matching_claim_enrollment",
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint("expense_minor > 0", name="expense"),
        sa.CheckConstraint("evidence_sha256 ~ '^[a-f0-9]{64}$'", name="evidence_digest"),
        sa.CheckConstraint("claim_sha256 ~ '^[a-f0-9]{64}$'", name="claim_digest"),
        sa.UniqueConstraint(
            "program_id", "evidence_sha256", name="uq_grow_matching_program_expense"
        ),
        sa.UniqueConstraint(
            "program_id", "evidence_id", name="uq_grow_matching_program_evidence_id"
        ),
    )
    op.create_index("ix_grow_matching_claim_cbo", _CLAIM, ["review_cbo_id", "submitted_at"])
    op.create_index("ix_grow_matching_claim_owner", _CLAIM, ["subject_id", "submitted_at"])
    op.create_table(
        _VERIFICATION,
        _ref("claim_id", _CLAIM, primary=True),
        _ref("verified_by", "uvse_identity"),
        _ref("verified_assignment_id", "uvse_admin_assignment"),
        sa.Column("decision", sa.String(12), nullable=False),
        sa.Column("eligible_minor", sa.BigInteger(), nullable=False),
        sa.Column("claim_sha256", sa.String(64), nullable=False),
        sa.Column("evidence_id", sa.Uuid(), nullable=False),
        sa.Column("evidence_sha256", sa.String(64), nullable=False),
        sa.Column("verified_at", sa.DateTime(timezone=True), nullable=False),
        _ref("audit_id", "uvse_audit_record", unique=True),
        sa.CheckConstraint("decision IN ('verified','declined')", name="decision"),
        sa.CheckConstraint(
            "(decision = 'verified' AND eligible_minor > 0) OR "
            "(decision = 'declined' AND eligible_minor = 0)",
            name="eligible_expense",
        ),
        sa.CheckConstraint("claim_sha256 ~ '^[a-f0-9]{64}$'", name="claim_digest"),
        sa.CheckConstraint("evidence_sha256 ~ '^[a-f0-9]{64}$'", name="evidence_digest"),
    )
    op.execute(
        f"""
        CREATE FUNCTION uvse_grow_matching_digest(parts text[]) RETURNS text
        LANGUAGE sql IMMUTABLE STRICT AS $$
            SELECT encode(sha256(decode(array_to_string(
                ARRAY(SELECT encode(convert_to(part, 'UTF8'), 'hex') FROM unnest(parts) AS part),
                '00'
            ), 'hex')), 'hex')
        $$;
        CREATE FUNCTION uvse_grow_matching_instant(instant timestamptz) RETURNS text
        LANGUAGE sql STABLE STRICT AS $$
            SELECT to_char(instant AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US') || '+00:00'
        $$;

        CREATE FUNCTION uvse_guard_grow_matching_evidence() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE
            milestone {_MILESTONE}%ROWTYPE;
            claim {_CLAIM}%ROWTYPE;
            program uvse_finance_grow_program%ROWTYPE;
            audit uvse_audit_record%ROWTYPE;
            reviewer uuid;
            authority uuid;
            role_required text;
            scope_ref uuid;
            source_action text;
            resource_type text;
            resource_ref uuid;
            digest text;
            decision_state text;
        BEGIN
            IF TG_OP <> 'INSERT' THEN
                RAISE EXCEPTION 'Grow matching evidence is immutable' USING ERRCODE = '23514';
            END IF;
            IF TG_TABLE_NAME = '{_MILESTONE}' THEN
                SELECT * INTO STRICT program FROM uvse_finance_grow_program WHERE id = NEW.program_id;
                IF NOT EXISTS (
                    SELECT 1 FROM uvse_finance_grow_program_version version_row
                    WHERE id = NEW.version_id AND program_id = program.id AND state = 'published'
                ) OR NEW.approved_at > clock_timestamp() OR NEW.closes_at <= clock_timestamp()
                THEN
                    RAISE EXCEPTION 'Grow matching requires a published version and current milestone window'
                        USING ERRCODE = '23514';
                END IF;
                reviewer := NEW.approved_by;
                authority := NEW.approved_assignment_id;
                role_required := program.publisher_organization_kind || '_admin';
                scope_ref := program.publisher_organization_id;
                source_action := 'finance.grow.matching.milestone_approved';
                resource_type := 'finance_grow_matching_milestone';
                resource_ref := NEW.id;
                digest := uvse_grow_matching_digest(ARRAY[
                    'uvse.grow.match.milestone.v1', program.id::text, NEW.version_id::text, NEW.code,
                    uvse_grow_matching_instant(NEW.opens_at), uvse_grow_matching_instant(NEW.closes_at),
                    NEW.cap_bps::text, NEW.maximum_award_minor::text
                ]);
                IF NEW.terms_sha256 IS DISTINCT FROM digest THEN
                    RAISE EXCEPTION 'Grow matching milestone terms changed' USING ERRCODE = '23514';
                END IF;
            ELSE
                IF TG_TABLE_NAME = '{_CLAIM}' THEN
                    claim := NEW;
                ELSE
                    SELECT * INTO STRICT claim FROM {_CLAIM} WHERE id = NEW.claim_id;
                END IF;
                SELECT * INTO STRICT milestone FROM {_MILESTONE} WHERE id = claim.milestone_id;
                SELECT * INTO STRICT program FROM uvse_finance_grow_program WHERE id = milestone.program_id;
                IF NOT EXISTS (
                    SELECT 1 FROM uvse_finance_grow_program_enrollment enrollment
                    JOIN uvse_finance_grow_program_terms_acceptance acceptance ON acceptance.enrollment_id = enrollment.id
                    JOIN uvse_membership member ON member.id = enrollment.membership_id
                    JOIN uvse_identity identity ON identity.id = member.user_id
                    JOIN uvse_organization cbo ON cbo.id = member.cbo_id
                    JOIN uvse_organization branch ON branch.id = cbo.parent_id
                    JOIN uvse_organization foundation ON foundation.id = branch.parent_id
                    LEFT JOIN uvse_organization local_group ON local_group.id = member.group_id
                    WHERE enrollment.id = claim.enrollment_id AND enrollment.state = 'enrolled'
                      AND enrollment.version_id = milestone.version_id AND enrollment.program_id = program.id
                      AND member.id = claim.membership_id AND identity.id = claim.subject_id
                      AND identity.status = 'active' AND identity.activated_at <= clock_timestamp()
                      AND member.state = 'active' AND member.starts_at <= clock_timestamp()
                      AND (member.expires_at IS NULL OR member.expires_at > clock_timestamp())
                      AND cbo.id = claim.review_cbo_id AND cbo.kind = 'cbo' AND cbo.state = 'active'
                      AND branch.kind = 'branch' AND branch.state = 'active'
                      AND foundation.kind = 'foundation' AND foundation.state = 'active'
                      AND (member.group_id IS NULL OR
                           (local_group.parent_id = cbo.id AND local_group.state = 'active'))
                      AND program.publisher_organization_id IN (branch.id, foundation.id)
                ) THEN
                    RAISE EXCEPTION 'Grow matching requires the exact enrolled member and CBO scope'
                        USING ERRCODE = '23514';
                END IF;
                scope_ref := claim.review_cbo_id;
                resource_type := 'finance_grow_matching_claim';
                resource_ref := claim.id;
                IF TG_TABLE_NAME = '{_CLAIM}' THEN
                    IF claim.submitted_at < milestone.opens_at OR claim.submitted_at > clock_timestamp()
                        OR clock_timestamp() >= milestone.closes_at
                    THEN
                        RAISE EXCEPTION 'Grow matching claim evidence window is closed' USING ERRCODE = '23514';
                    END IF;
                    reviewer := claim.subject_id;
                    source_action := 'finance.grow.matching.claim_submitted';
                    digest := uvse_grow_matching_digest(ARRAY[
                        'uvse.grow.match.claim.v1', milestone.id::text, milestone.terms_sha256,
                        claim.enrollment_id::text, scope_ref::text, claim.expense_minor::text,
                        claim.evidence_id::text, claim.evidence_sha256
                    ]);
                    IF claim.claim_sha256 IS DISTINCT FROM digest THEN
                        RAISE EXCEPTION 'Grow matching expenditure evidence changed' USING ERRCODE = '23514';
                    END IF;
                ELSE
                    IF NEW.claim_sha256 IS DISTINCT FROM claim.claim_sha256 OR NEW.eligible_minor > claim.expense_minor
                       OR NEW.verified_at < claim.submitted_at OR NEW.verified_at > clock_timestamp()
                       OR uvse_finance_group_same_person(NEW.verified_by, claim.subject_id)
                       OR uvse_finance_group_same_person(NEW.verified_by, milestone.approved_by)
                    THEN
                        RAISE EXCEPTION 'Grow matching requires independent verification of exact eligible expense'
                            USING ERRCODE = '23514';
                    END IF;
                    reviewer := NEW.verified_by;
                    authority := NEW.verified_assignment_id;
                    role_required := 'cbo_admin';
                    source_action := 'finance.grow.matching.claim_verified';
                    decision_state := NEW.decision;
                    digest := uvse_grow_matching_digest(ARRAY[
                        'uvse.grow.match.verification.v1', claim.claim_sha256, NEW.decision,
                        NEW.eligible_minor::text, NEW.evidence_id::text, NEW.evidence_sha256
                    ]);
                END IF;
            END IF;
            IF authority IS NOT NULL AND NOT EXISTS (
                SELECT 1 FROM uvse_admin_assignment grant_row
                JOIN uvse_organization organization ON organization.id = grant_row.organization_id
                JOIN uvse_identity identity ON identity.id = grant_row.user_id
                WHERE grant_row.id = authority AND grant_row.user_id = reviewer
                  AND organization.id = scope_ref AND organization.state = 'active'
                  AND grant_row.scope_kind = organization.kind
                  AND grant_row.role = role_required AND grant_row.state = 'active'
                  AND grant_row.starts_at <= clock_timestamp()
                  AND (grant_row.expires_at IS NULL OR grant_row.expires_at > clock_timestamp())
                  AND identity.status = 'active'
            ) THEN
                RAISE EXCEPTION 'Grow matching evidence requires current exact role authority'
                    USING ERRCODE = '23514';
            END IF;
            SELECT * INTO STRICT audit FROM uvse_audit_record WHERE id = NEW.audit_id;
            IF audit.action IS DISTINCT FROM source_action OR audit.outcome <> 'success'
                OR audit.actor_type <> 'user' OR audit.actor_id IS DISTINCT FROM reviewer
                OR audit.scope_id IS DISTINCT FROM scope_ref OR audit.resource_id IS DISTINCT FROM resource_ref
                OR audit.resource_type IS DISTINCT FROM resource_type
                OR audit.details ->> 'terms_sha256' IS DISTINCT FROM 'sha256:' || digest
                OR audit.details ->> 'assignment_id' IS DISTINCT FROM authority::text
                OR (decision_state IS NOT NULL AND audit.details ->> 'state' IS DISTINCT FROM decision_state)
            THEN
                RAISE EXCEPTION 'Grow matching requires exact immutable audit evidence' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;
        """
    )
    for table in (_MILESTONE, _CLAIM, _VERIFICATION):
        op.execute(
            f"CREATE TRIGGER {table}_guard BEFORE INSERT OR UPDATE OR DELETE ON {table} "
            "FOR EACH ROW EXECUTE FUNCTION uvse_guard_grow_matching_evidence()"
        )
        op.execute(
            f"CREATE TRIGGER {table}_retention BEFORE TRUNCATE ON {table} "
            "FOR EACH STATEMENT EXECUTE FUNCTION uvse_guard_grow_matching_evidence()"
        )


def downgrade() -> None:
    for table in (_VERIFICATION, _CLAIM, _MILESTONE):
        op.execute(f"LOCK TABLE {table} IN ACCESS EXCLUSIVE MODE")
        if op.get_bind().scalar(sa.text(f"SELECT EXISTS (SELECT 1 FROM {table})")):
            raise RuntimeError("Grow matching evidence must be retained")
    for table in (_VERIFICATION, _CLAIM, _MILESTONE):
        op.drop_table(table)
    op.execute("DROP FUNCTION uvse_guard_grow_matching_evidence()")
    op.execute("DROP FUNCTION uvse_grow_matching_instant(timestamptz)")
    op.execute("DROP FUNCTION uvse_grow_matching_digest(text[])")
