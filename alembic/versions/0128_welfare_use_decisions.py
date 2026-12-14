"""Retain exact welfare reservations, disclosed residual use and two scoped decisions."""

from collections.abc import Sequence
from uuid import UUID

import sqlalchemy as sa

from alembic import op

revision: str = "0128_welfare_use_decisions"
down_revision: str | None = "0127_welfare_fund_custody"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TERMS = "uvse_finance_welfare_residual_terms"
_CASES = "uvse_finance_welfare_use_case"
_DECISIONS = "uvse_finance_welfare_use_decision"


def _identity(name: str) -> sa.Column[UUID]:
    return sa.Column(
        name, sa.Uuid(), sa.ForeignKey("uvse_identity.id", ondelete="RESTRICT"), nullable=False
    )


def _assignment(name: str) -> sa.Column[UUID]:
    return sa.Column(
        name,
        sa.Uuid(),
        sa.ForeignKey("uvse_admin_assignment.id", ondelete="RESTRICT"),
        nullable=False,
    )


def _audit() -> sa.Column[UUID]:
    return sa.Column(
        "audit_id",
        sa.Uuid(),
        sa.ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"),
        nullable=False,
        unique=True,
    )


def upgrade() -> None:
    op.create_table(
        _TERMS,
        sa.Column(
            "proposal_id",
            sa.Uuid(),
            sa.ForeignKey("uvse_finance_welfare_fund_proposal.id", ondelete="RESTRICT"),
            primary_key=True,
        ),
        sa.Column("disposition", sa.String(32), nullable=False),
        sa.Column("terms_sha256", sa.String(64), nullable=False),
        sa.CheckConstraint("disposition = 'pay_verified_beneficiary'", name="disposition"),
        sa.CheckConstraint("terms_sha256 ~ '^[a-f0-9]{64}$'", name="terms_digest"),
    )
    op.create_table(
        _CASES,
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "fund_id",
            sa.Uuid(),
            sa.ForeignKey("uvse_finance_welfare_fund.proposal_id", ondelete="RESTRICT"),
            nullable=False,
        ),
        _identity("requester_id"),
        _assignment("requester_assignment_id"),
        sa.Column("kind", sa.String(32), nullable=False),
        sa.Column("amount_minor", sa.BigInteger(), nullable=False),
        sa.Column("evidence_id", sa.Uuid(), nullable=False),
        sa.Column("evidence_sha256", sa.String(64), nullable=False),
        sa.Column("case_sha256", sa.String(64), nullable=False),
        sa.Column("requested_at", sa.DateTime(timezone=True), nullable=False),
        _audit(),
        sa.CheckConstraint("kind IN ('payout','residual_beneficiary')", name="kind"),
        sa.CheckConstraint("amount_minor > 0", name="amount"),
        sa.CheckConstraint("evidence_sha256 ~ '^[a-f0-9]{64}$'", name="evidence_digest"),
        sa.CheckConstraint("case_sha256 ~ '^[a-f0-9]{64}$'", name="case_digest"),
    )
    op.create_index("ix_welfare_use_case_fund", _CASES, ["fund_id", "requested_at"])
    op.create_table(
        _DECISIONS,
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "case_id", sa.Uuid(), sa.ForeignKey(f"{_CASES}.id", ondelete="RESTRICT"), nullable=False
        ),
        _identity("reviewer_id"),
        _assignment("reviewer_assignment_id"),
        sa.Column("side", sa.String(12), nullable=False),
        sa.Column("decision", sa.String(12), nullable=False),
        sa.Column("case_sha256", sa.String(64), nullable=False),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=False),
        _audit(),
        sa.CheckConstraint("side IN ('cbo','branch')", name="side"),
        sa.CheckConstraint("decision IN ('approved','declined')", name="decision"),
        sa.CheckConstraint("case_sha256 ~ '^[a-f0-9]{64}$'", name="case_digest"),
        sa.UniqueConstraint("case_id", "side", name="uq_welfare_use_decision_side"),
        sa.UniqueConstraint("case_id", "reviewer_id", name="uq_welfare_use_decision_reviewer"),
    )
    op.execute(
        """
        CREATE FUNCTION uvse_welfare_use_digest(parts text[]) RETURNS text
        LANGUAGE sql IMMUTABLE STRICT AS $$
            SELECT encode(sha256(decode(array_to_string(
                ARRAY(SELECT encode(convert_to(part, 'UTF8'), 'hex') FROM unnest(parts) AS part),
                '00'
            ), 'hex')), 'hex')
        $$;

        CREATE FUNCTION uvse_guard_welfare_residual_terms() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP <> 'INSERT' OR NOT EXISTS (
                SELECT 1 FROM uvse_finance_welfare_fund_proposal proposal
                JOIN uvse_audit_record audit ON audit.id = proposal.audit_id
                WHERE proposal.id = NEW.proposal_id
                  AND audit.details ->> 'terms_sha256' = 'sha256:' || NEW.terms_sha256
                  AND NEW.terms_sha256 = uvse_welfare_use_digest(ARRAY[
                      'uvse.welfare.residual.v1', proposal.terms_sha256, NEW.disposition
                  ])
            ) THEN
                RAISE EXCEPTION 'Welfare residual terms must match immutable disclosure'
                    USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;

        CREATE FUNCTION uvse_welfare_use_same_person(first_id uuid, second_id uuid) RETURNS boolean
        LANGUAGE sql AS $$
            SELECT first_id = second_id OR EXISTS (
                SELECT 1 FROM uvse_identity_person_binding first_binding
                JOIN uvse_identity_person_binding second_binding
                ON first_binding.person_id = second_binding.person_id
                WHERE first_binding.identity_id = first_id AND second_binding.identity_id = second_id
            ) OR EXISTS (
                SELECT 1 FROM uvse_identity_person_event first_event
                JOIN uvse_identity_person_event second_event ON first_event.person_id = second_event.person_id
                WHERE first_event.identity_id = first_id AND second_event.identity_id = second_id
                  AND first_event.event_type = 'linked' AND second_event.event_type = 'linked'
            )
        $$;

        CREATE FUNCTION uvse_welfare_use_authority(
            assignment_id uuid, actor uuid, organization uuid, required_kind text, required_role text
        ) RETURNS boolean
        LANGUAGE sql AS $$
            SELECT EXISTS (
                SELECT 1 FROM uvse_admin_assignment grant_row
                JOIN uvse_identity identity ON identity.id = grant_row.user_id
                JOIN uvse_organization org ON org.id = grant_row.organization_id
                WHERE grant_row.id = assignment_id AND identity.id = actor AND identity.status = 'active'
                  AND org.id = organization AND org.state = 'active' AND org.kind = required_kind
                  AND grant_row.scope_kind = required_kind AND grant_row.role = required_role
                  AND grant_row.state = 'active' AND grant_row.starts_at <= clock_timestamp()
                  AND (grant_row.expires_at IS NULL OR grant_row.expires_at > clock_timestamp())
            )
        $$;

        CREATE FUNCTION uvse_guard_welfare_use_evidence() RETURNS trigger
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
    for table, guard in (
        (_TERMS, "uvse_guard_welfare_residual_terms"),
        (_CASES, "uvse_guard_welfare_use_evidence"),
        (_DECISIONS, "uvse_guard_welfare_use_evidence"),
    ):
        op.execute(
            f"CREATE TRIGGER {table}_guard BEFORE INSERT OR UPDATE OR DELETE "
            f"ON {table} FOR EACH ROW EXECUTE FUNCTION {guard}()"
        )
        op.execute(
            f"CREATE TRIGGER {table}_retention BEFORE TRUNCATE "
            f"ON {table} FOR EACH STATEMENT EXECUTE FUNCTION {guard}()"
        )


def downgrade() -> None:
    for table in (_DECISIONS, _CASES, _TERMS):
        op.execute(f"LOCK TABLE {table} IN ACCESS EXCLUSIVE MODE")
        if op.get_bind().scalar(sa.text(f"SELECT EXISTS (SELECT 1 FROM {table})")):
            raise RuntimeError("Welfare disclosure and approval history must be retained")
    for table in (_DECISIONS, _CASES, _TERMS):
        op.drop_table(table)
    op.execute("DROP FUNCTION uvse_guard_welfare_use_evidence()")
    op.execute("DROP FUNCTION uvse_welfare_use_authority(uuid, uuid, uuid, text, text)")
    op.execute("DROP FUNCTION uvse_welfare_use_same_person(uuid, uuid)")
    op.execute("DROP FUNCTION uvse_guard_welfare_residual_terms()")
    op.execute("DROP FUNCTION uvse_welfare_use_digest(text[])")
