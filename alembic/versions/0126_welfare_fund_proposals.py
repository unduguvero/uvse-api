"""Retain private proposed welfare terms and exact scoped authority."""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0126_welfare_fund_proposals"
down_revision: str | None = "0122_grow_contribution_mandate"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TABLE = "uvse_finance_welfare_fund_proposal"


def upgrade() -> None:
    op.create_table(
        _TABLE,
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("group_id", sa.Uuid(), nullable=False),
        sa.Column("cbo_id", sa.Uuid(), nullable=False),
        sa.Column("branch_id", sa.Uuid(), nullable=False),
        sa.Column("proposer_id", sa.Uuid(), nullable=False),
        sa.Column("proposer_assignment_id", sa.Uuid(), nullable=False),
        sa.Column("beneficiary_id", sa.Uuid(), nullable=False),
        sa.Column("beneficiary_membership_id", sa.Uuid(), nullable=False),
        sa.Column("purpose", sa.String(24), nullable=False),
        sa.Column("target_minor", sa.BigInteger(), nullable=False),
        sa.Column("closes_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("allow_partial_before_target", sa.Boolean(), nullable=False),
        sa.Column("evidence_id", sa.Uuid(), nullable=False),
        sa.Column("evidence_sha256", sa.String(64), nullable=False),
        sa.Column("terms_sha256", sa.String(64), nullable=False),
        sa.Column("proposed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("audit_id", sa.Uuid(), nullable=False, unique=True),
        sa.CheckConstraint(
            "purpose IN ('medical','bereavement','disaster','education','other')",
            name="purpose",
        ),
        sa.CheckConstraint("target_minor > 0 AND closes_at > proposed_at", name="fund_terms"),
        sa.CheckConstraint("evidence_sha256 ~ '^[a-f0-9]{64}$'", name="evidence_digest"),
        sa.CheckConstraint("terms_sha256 ~ '^[a-f0-9]{64}$'", name="terms_digest"),
        sa.ForeignKeyConstraint(
            ["group_id", "cbo_id"],
            ["uvse_organization.id", "uvse_organization.parent_id"],
            name="fk_welfare_proposal_group",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["cbo_id", "branch_id"],
            ["uvse_organization.id", "uvse_organization.parent_id"],
            name="fk_welfare_proposal_cbo",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(["proposer_id"], ["uvse_identity.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(
            ["proposer_assignment_id"], ["uvse_admin_assignment.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["beneficiary_membership_id", "beneficiary_id"],
            ["uvse_membership.id", "uvse_membership.user_id"],
            name="fk_welfare_proposal_beneficiary",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(["audit_id"], ["uvse_audit_record.id"], ondelete="RESTRICT"),
    )
    op.create_index("ix_welfare_proposal_group", _TABLE, ["group_id", "proposed_at"])
    op.execute(
        """
        CREATE FUNCTION uvse_guard_welfare_fund_proposal() RETURNS trigger
        LANGUAGE plpgsql AS $$
        DECLARE
            at_commit timestamptz := clock_timestamp();
            separator bytea := decode('00', 'hex');
            utc_close timestamp;
            canonical_close text;
        BEGIN
            IF TG_OP <> 'INSERT' THEN
                RAISE EXCEPTION 'Welfare fund proposal history is immutable' USING ERRCODE = '23514';
            END IF;
            IF NEW.proposed_at > at_commit OR NEW.closes_at <= at_commit OR NOT EXISTS (
                SELECT 1 FROM uvse_organization g
                JOIN uvse_organization c ON c.id = NEW.cbo_id AND c.id = g.parent_id
                JOIN uvse_organization b ON b.id = NEW.branch_id AND b.id = c.parent_id
                JOIN uvse_organization f ON f.id = b.parent_id
                JOIN uvse_admin_assignment leader ON leader.id = NEW.proposer_assignment_id
                JOIN uvse_identity proposer ON proposer.id = NEW.proposer_id
                JOIN uvse_identity beneficiary ON beneficiary.id = NEW.beneficiary_id
                JOIN uvse_membership member ON member.id = NEW.beneficiary_membership_id
                JOIN uvse_audit_record audit ON audit.id = NEW.audit_id
                WHERE g.id = NEW.group_id
                  AND g.kind = 'group' AND g.state = 'active'
                  AND c.kind = 'cbo' AND c.state = 'active'
                  AND b.kind = 'branch' AND b.state = 'active'
                  AND f.kind = 'foundation' AND f.state = 'active'
                  AND leader.user_id = proposer.id AND proposer.status = 'active'
                  AND leader.organization_id = g.id AND leader.scope_kind = 'group'
                  AND leader.role = 'group_leader' AND leader.state = 'active'
                  AND leader.starts_at <= at_commit
                  AND (leader.expires_at IS NULL OR leader.expires_at > at_commit)
                  AND beneficiary.status = 'active' AND beneficiary.activated_at <= at_commit
                  AND member.user_id = beneficiary.id AND member.state = 'active'
                  AND member.group_id = g.id AND member.cbo_id = c.id
                  AND member.starts_at <= at_commit
                  AND (member.expires_at IS NULL OR member.expires_at > at_commit)
                  AND audit.action = 'finance.welfare.fund.proposed' AND audit.outcome = 'success'
                  AND audit.actor_type = 'user' AND audit.actor_id = proposer.id AND audit.scope_id = g.id
                  AND audit.resource_type = 'finance_welfare_fund_proposal' AND audit.resource_id = NEW.id
                  AND audit.details ->> 'purpose' = 'welfare_fund'
                  AND audit.details -> 'amount_minor' = to_jsonb(NEW.target_minor)
            ) THEN
                RAISE EXCEPTION 'Welfare fund proposal requires current exact scope and audit'
                    USING ERRCODE = '23514';
            END IF;
            utc_close := NEW.closes_at AT TIME ZONE 'UTC';
            canonical_close := to_char(utc_close, 'YYYY-MM-DD"T"HH24:MI:SS') ||
                CASE WHEN to_char(utc_close, 'US') = '000000' THEN ''
                     ELSE '.' || to_char(utc_close, 'US') END || '+00:00';
            IF NEW.terms_sha256 IS DISTINCT FROM encode(sha256(
                convert_to('uvse.welfare.proposal.v1', 'UTF8') || separator ||
                convert_to(NEW.group_id::text, 'UTF8') || separator ||
                convert_to(NEW.cbo_id::text, 'UTF8') || separator ||
                convert_to(NEW.branch_id::text, 'UTF8') || separator ||
                convert_to(NEW.beneficiary_id::text, 'UTF8') || separator ||
                convert_to(NEW.beneficiary_membership_id::text, 'UTF8') || separator ||
                convert_to(NEW.purpose, 'UTF8') || separator ||
                convert_to(NEW.target_minor::text, 'UTF8') || separator ||
                convert_to(canonical_close, 'UTF8') || separator ||
                convert_to(NEW.allow_partial_before_target::text, 'UTF8') || separator ||
                convert_to(NEW.evidence_id::text, 'UTF8') || separator ||
                convert_to(NEW.evidence_sha256, 'UTF8') || separator ||
                convert_to('case_specific_hold', 'UTF8')
            ), 'hex') THEN
                RAISE EXCEPTION 'Welfare fund proposal requires exact disclosed terms'
                    USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$
        """
    )
    op.execute(
        f"CREATE TRIGGER uvse_welfare_fund_proposal_guard BEFORE INSERT OR UPDATE OR DELETE "
        f"ON {_TABLE} FOR EACH ROW EXECUTE FUNCTION uvse_guard_welfare_fund_proposal()"
    )
    op.execute(
        f"CREATE TRIGGER uvse_welfare_fund_proposal_retention BEFORE TRUNCATE "
        f"ON {_TABLE} FOR EACH STATEMENT EXECUTE FUNCTION uvse_guard_welfare_fund_proposal()"
    )


def downgrade() -> None:
    op.execute(f"LOCK TABLE {_TABLE} IN ACCESS EXCLUSIVE MODE")
    if op.get_bind().scalar(sa.text(f"SELECT EXISTS (SELECT 1 FROM {_TABLE})")):
        raise RuntimeError("Welfare fund proposal history must be retained")
    op.drop_table(_TABLE)
    op.execute("DROP FUNCTION uvse_guard_welfare_fund_proposal()")
