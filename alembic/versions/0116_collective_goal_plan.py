"""Retain versioned collective-goal business plans and individual signed votes."""

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0116_collective_goal_plan"
down_revision: str | None = "0115_mgr_recovery_notice_mandate"
branch_labels: str | tuple[str, ...] | None = None
depends_on: str | tuple[str, ...] | None = None

_PLAN = "uvse_finance_collective_goal_plan"
_VOTE = "uvse_finance_collective_goal_plan_vote"
_MAX_MINOR = 9_223_372_036_854_775_807


def upgrade() -> None:
    op.create_table(
        _PLAN,
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "goal_id",
            sa.Uuid(),
            sa.ForeignKey("uvse_finance_contribution_program.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("revision", sa.Integer(), nullable=False),
        sa.Column("goal_version", sa.Integer(), nullable=False),
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("organization_kind", sa.String(16), nullable=False),
        sa.Column("proposer_id", sa.Uuid(), nullable=False),
        sa.Column("proposer_membership_id", sa.Uuid(), nullable=False),
        sa.Column(
            "proposer_appointment_id",
            sa.Uuid(),
            sa.ForeignKey("uvse_executive_appointment.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("beneficiary_identity_id", sa.Uuid()),
        sa.Column("beneficiary_membership_id", sa.Uuid()),
        sa.Column(
            "beneficiary_organization_id",
            sa.Uuid(),
            sa.ForeignKey("uvse_organization.id", ondelete="RESTRICT"),
        ),
        sa.Column("goal_target_minor", sa.BigInteger(), nullable=False),
        sa.Column("budget_minor", sa.BigInteger(), nullable=False),
        sa.Column("purpose", sa.String(300), nullable=False),
        sa.Column("objective", sa.String(1000), nullable=False),
        sa.Column("starts_on", sa.Date(), nullable=False),
        sa.Column("ends_on", sa.Date(), nullable=False),
        sa.Column("evidence_refs", postgresql.JSONB(), nullable=False),
        sa.Column("terms_digest", sa.String(64), nullable=False),
        sa.Column("proposed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "audit_record_id",
            sa.Uuid(),
            sa.ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["organization_id", "organization_kind"],
            ["uvse_organization.id", "uvse_organization.kind"],
            name="fk_collective_goal_plan_scope",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["proposer_membership_id", "proposer_id"],
            ["uvse_membership.id", "uvse_membership.user_id"],
            name="fk_collective_goal_plan_proposer",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["beneficiary_membership_id", "beneficiary_identity_id"],
            ["uvse_membership.id", "uvse_membership.user_id"],
            name="fk_collective_goal_plan_beneficiary_member",
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint(
            "organization_kind IN ('group', 'cbo')", name=op.f(f"ck_{_PLAN}_scope_kind")
        ),
        sa.CheckConstraint("revision > 0 AND goal_version > 0", name=op.f(f"ck_{_PLAN}_versions")),
        sa.CheckConstraint(
            f"goal_target_minor BETWEEN 1 AND {_MAX_MINOR} AND budget_minor BETWEEN 1 AND {_MAX_MINOR}",
            name=op.f(f"ck_{_PLAN}_amounts"),
        ),
        sa.CheckConstraint(
            "length(btrim(purpose)) BETWEEN 1 AND 300", name=op.f(f"ck_{_PLAN}_purpose")
        ),
        sa.CheckConstraint(
            "length(btrim(objective)) BETWEEN 1 AND 1000", name=op.f(f"ck_{_PLAN}_objective")
        ),
        sa.CheckConstraint("ends_on >= starts_on", name=op.f(f"ck_{_PLAN}_timeline")),
        sa.CheckConstraint(
            "terms_digest ~ '^[a-f0-9]{64}$'", name=op.f(f"ck_{_PLAN}_terms_digest")
        ),
        sa.CheckConstraint(
            "jsonb_typeof(evidence_refs) = 'array' AND jsonb_array_length(evidence_refs) BETWEEN 1 AND 8",
            name=op.f(f"ck_{_PLAN}_evidence_refs"),
        ),
        sa.CheckConstraint(
            "(beneficiary_identity_id IS NOT NULL AND beneficiary_membership_id IS NOT NULL "
            "AND beneficiary_organization_id IS NULL) OR "
            "(beneficiary_identity_id IS NULL AND beneficiary_membership_id IS NULL "
            "AND beneficiary_organization_id IS NOT NULL AND beneficiary_organization_id = organization_id)",
            name=op.f(f"ck_{_PLAN}_beneficiary"),
        ),
        sa.UniqueConstraint("goal_id", "revision", name="uq_collective_goal_plan_revision"),
        sa.UniqueConstraint("audit_record_id", name="uq_collective_goal_plan_audit"),
    )
    op.create_table(
        _VOTE,
        sa.Column(
            "plan_id",
            sa.Uuid(),
            sa.ForeignKey(f"{_PLAN}.id", ondelete="RESTRICT"),
            primary_key=True,
        ),
        sa.Column("office", sa.String(16), primary_key=True),
        sa.Column(
            "office_appointment_id",
            sa.Uuid(),
            sa.ForeignKey("uvse_executive_appointment.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("voter_id", sa.Uuid(), nullable=False),
        sa.Column("voter_membership_id", sa.Uuid(), nullable=False),
        sa.Column("voter_person_key", sa.Uuid(), nullable=False),
        sa.Column("decision", sa.String(8), nullable=False),
        sa.Column("voted_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "audit_record_id",
            sa.Uuid(),
            sa.ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["voter_membership_id", "voter_id"],
            ["uvse_membership.id", "uvse_membership.user_id"],
            name="fk_collective_goal_vote_member",
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint(
            "office IN ('chairperson', 'secretary', 'treasurer')", name=op.f(f"ck_{_VOTE}_office")
        ),
        sa.CheckConstraint("decision IN ('approve', 'decline')", name=op.f(f"ck_{_VOTE}_decision")),
        sa.UniqueConstraint("plan_id", "voter_id", name="uq_collective_goal_vote_identity"),
        sa.UniqueConstraint("plan_id", "voter_person_key", name="uq_collective_goal_vote_person"),
        sa.UniqueConstraint("audit_record_id", name="uq_collective_goal_vote_audit"),
    )
    op.execute(
        """
        CREATE FUNCTION uvse_collective_goal_member(
            mid uuid, uid uuid, scope_id uuid, scope_kind text, at_time timestamptz,
            direct_only boolean
        ) RETURNS boolean STABLE LANGUAGE sql AS $$
            SELECT EXISTS (
                SELECT 1 FROM uvse_membership member
                JOIN uvse_identity identity ON identity.id = member.user_id
                WHERE member.id = mid AND member.user_id = uid AND member.state = 'active'
                  AND member.starts_at <= at_time
                  AND (member.expires_at IS NULL OR member.expires_at > at_time)
                  AND identity.status = 'active' AND identity.activated_at <= at_time
                  AND (
                      (scope_kind = 'group' AND member.group_id = scope_id) OR
                      (scope_kind = 'cbo' AND member.cbo_id = scope_id AND
                          (NOT direct_only OR member.group_id IS NULL))
                  )
            )
        $$;
        CREATE FUNCTION uvse_collective_goal_same_person(first_id uuid, second_id uuid)
        RETURNS boolean STABLE LANGUAGE sql AS $$
            SELECT COALESCE(first_id = second_id, false) OR EXISTS (
                SELECT 1 FROM uvse_identity_person_binding first_binding
                JOIN uvse_identity_person_binding second_binding USING (person_id)
                WHERE first_binding.identity_id = first_id
                  AND second_binding.identity_id = second_id
            ) OR EXISTS (
                SELECT 1 FROM uvse_identity_person_event first_event
                JOIN uvse_identity_person_event second_event USING (person_id)
                WHERE first_event.identity_id = first_id AND first_event.event_type = 'linked'
                  AND second_event.identity_id = second_id AND second_event.event_type = 'linked'
            )
        $$;
        """
    )
    op.execute(
        f"""
        CREATE FUNCTION uvse_collective_goal_plan_insert() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE
            goal uvse_finance_contribution_program%ROWTYPE;
            references_json text;
            disclosure text;
        BEGIN
            SELECT * INTO goal FROM uvse_finance_contribution_program
                WHERE id = NEW.goal_id FOR UPDATE;
            IF goal.program_type IS DISTINCT FROM 'organization_goal'
               OR goal.owner_type <> 'organization'
               OR goal.state NOT IN ('approved','active','paused')
               OR goal.owner_organization_id IS DISTINCT FROM NEW.organization_id
               OR goal.scope_organization_id IS DISTINCT FROM NEW.organization_id
               OR goal.version <> NEW.goal_version
               OR goal.proposed_target_minor IS DISTINCT FROM NEW.goal_target_minor
               OR goal.beneficiary_identity_id IS DISTINCT FROM NEW.beneficiary_identity_id
               OR goal.beneficiary_organization_id IS DISTINCT FROM NEW.beneficiary_organization_id
               OR NEW.proposed_at > clock_timestamp()
               OR NEW.revision <> COALESCE(
                   (SELECT MAX(revision) FROM {_PLAN} WHERE goal_id = goal.id), 0
               ) + 1
               OR NOT EXISTS (
                   SELECT 1 FROM uvse_executive_appointment appointment
                   WHERE appointment.id = NEW.proposer_appointment_id
                     AND appointment.member_user_id = NEW.proposer_id
                     AND appointment.membership_id = NEW.proposer_membership_id
                     AND appointment.organization_id = NEW.organization_id
                     AND appointment.organization_kind = NEW.organization_kind
                     AND appointment.state = 'active' AND appointment.appointed_at <= NEW.proposed_at
               )
               OR NOT uvse_collective_goal_member(
                   NEW.proposer_membership_id, NEW.proposer_id, NEW.organization_id,
                   NEW.organization_kind, NEW.proposed_at, false
               )
               OR (NEW.beneficiary_identity_id IS NOT NULL AND NOT uvse_collective_goal_member(
                   NEW.beneficiary_membership_id, NEW.beneficiary_identity_id, NEW.organization_id,
                   NEW.organization_kind, NEW.proposed_at, true
               )) THEN
                RAISE EXCEPTION 'Collective goal plan is outside exact terms or scope' USING ERRCODE = '23514';
            END IF;

            IF EXISTS (
                SELECT 1 FROM jsonb_array_elements(NEW.evidence_refs) item
                WHERE jsonb_typeof(item) <> 'object'
                   OR jsonb_typeof(item -> 'reference_id') IS DISTINCT FROM 'string'
                   OR jsonb_typeof(item -> 'sha256') IS DISTINCT FROM 'string'
                   OR item - 'reference_id' - 'sha256' <> '{{}}'::jsonb
                   OR (item ->> 'reference_id' ~ '^[a-f0-9]{{8}}(-[a-f0-9]{{4}}){{3}}-[a-f0-9]{{12}}$') IS NOT TRUE
                   OR (item ->> 'sha256' ~ '^[a-f0-9]{{64}}$') IS NOT TRUE
            ) OR (SELECT COUNT(DISTINCT item ->> 'reference_id')
                  FROM jsonb_array_elements(NEW.evidence_refs) item) <> jsonb_array_length(NEW.evidence_refs)
              OR NEW.evidence_refs IS DISTINCT FROM (
                  SELECT jsonb_agg(item ORDER BY (item ->> 'reference_id') COLLATE "C")
                  FROM jsonb_array_elements(NEW.evidence_refs) item
              ) THEN
                RAISE EXCEPTION 'Collective goal evidence references are invalid' USING ERRCODE = '23514';
            END IF;

            SELECT '[' || string_agg(
                '{{"reference_id":' || to_json(item ->> 'reference_id')::text
                    || ',"sha256":' || to_json(item ->> 'sha256')::text || '}}',
                ',' ORDER BY (item ->> 'reference_id') COLLATE "C"
            ) || ']' INTO references_json FROM jsonb_array_elements(NEW.evidence_refs) item;
            disclosure := '[' || array_to_string(ARRAY[
                '"uvse-collective-goal-plan-v1"', to_json(NEW.id)::text, to_json(NEW.goal_id)::text,
                NEW.goal_version::text, to_json(NEW.organization_id)::text, to_json(NEW.organization_kind)::text,
                NEW.revision::text, to_json(NEW.proposer_id)::text, to_json(NEW.proposer_membership_id)::text,
                to_json(NEW.proposer_appointment_id)::text, to_json(NEW.beneficiary_identity_id)::text,
                to_json(NEW.beneficiary_membership_id)::text, to_json(NEW.beneficiary_organization_id)::text,
                '"KES"', NEW.goal_target_minor::text, NEW.budget_minor::text, to_json(NEW.purpose)::text,
                to_json(NEW.objective)::text, to_json(NEW.starts_on)::text, to_json(NEW.ends_on)::text,
                references_json
            ], ',', 'null') || ']';
            IF NEW.terms_digest IS DISTINCT FROM encode(sha256(convert_to(disclosure, 'UTF8')), 'hex')
               OR NOT EXISTS (
                   SELECT 1 FROM uvse_audit_record audit
                   WHERE audit.id = NEW.audit_record_id AND audit.action = 'finance.collective_goal.plan_proposed'
                     AND audit.actor_type = 'user' AND audit.actor_id = NEW.proposer_id
                     AND audit.resource_type = 'finance_collective_goal_plan' AND audit.resource_id = NEW.id
                     AND audit.scope_id = NEW.organization_id AND audit.outcome = 'success'
                     AND audit.details ->> 'terms_sha256' = 'sha256:' || NEW.terms_digest
                     AND audit.details -> 'version' = to_jsonb(NEW.revision)
                     AND audit.details -> 'amount_minor' = to_jsonb(NEW.budget_minor)
                     AND audit.details ->> 'state' = 'proposed'
               ) THEN
                RAISE EXCEPTION 'Collective goal disclosure lacks matching audit evidence' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE TRIGGER trg_collective_goal_plan_insert
        BEFORE INSERT ON {_PLAN} FOR EACH ROW EXECUTE FUNCTION uvse_collective_goal_plan_insert();
        """
    )
    op.execute(
        f"""
        CREATE FUNCTION uvse_collective_goal_vote_insert() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE
            plan {_PLAN}%ROWTYPE;
            seat uvse_executive_appointment%ROWTYPE;
            goal uvse_finance_contribution_program%ROWTYPE;
            incumbent boolean;
        BEGIN
            SELECT * INTO plan FROM {_PLAN} WHERE id = NEW.plan_id;
            SELECT * INTO goal FROM uvse_finance_contribution_program WHERE id = plan.goal_id FOR UPDATE;
            SELECT * INTO seat FROM uvse_executive_appointment WHERE id = NEW.office_appointment_id;
            incumbent := seat.member_user_id = NEW.voter_id AND seat.membership_id = NEW.voter_membership_id;
            IF plan.goal_version IS DISTINCT FROM goal.version
               OR goal.scope_organization_id IS DISTINCT FROM plan.organization_id
               OR goal.owner_organization_id IS DISTINCT FROM plan.organization_id
               OR goal.program_type IS DISTINCT FROM 'organization_goal'
               OR goal.state NOT IN ('approved','active','paused')
               OR plan.goal_target_minor IS DISTINCT FROM goal.proposed_target_minor
               OR plan.beneficiary_identity_id IS DISTINCT FROM goal.beneficiary_identity_id
               OR plan.beneficiary_organization_id IS DISTINCT FROM goal.beneficiary_organization_id
               OR EXISTS (SELECT 1 FROM {_PLAN} newer WHERE newer.goal_id = plan.goal_id
                          AND newer.revision > plan.revision)
               OR NEW.voted_at < plan.proposed_at OR NEW.voted_at > clock_timestamp()
               OR NOT EXISTS (
                   SELECT 1 FROM uvse_executive_appointment proposer
                   WHERE proposer.id = plan.proposer_appointment_id AND proposer.state = 'active'
                     AND uvse_collective_goal_member(
                         proposer.membership_id, proposer.member_user_id, plan.organization_id,
                         plan.organization_kind, NEW.voted_at, false
                     )
               )
               OR (plan.beneficiary_identity_id IS NOT NULL AND NOT uvse_collective_goal_member(
                   plan.beneficiary_membership_id, plan.beneficiary_identity_id, plan.organization_id,
                   plan.organization_kind, NEW.voted_at, true
               ))
               OR seat.organization_id IS DISTINCT FROM plan.organization_id
               OR seat.organization_kind IS DISTINCT FROM plan.organization_kind
               OR seat.office IS DISTINCT FROM NEW.office OR seat.state <> 'active'
               OR seat.appointed_at > NEW.voted_at
               OR NOT uvse_collective_goal_member(
                   seat.membership_id, seat.member_user_id, plan.organization_id,
                   plan.organization_kind, NEW.voted_at, false
               )
               OR NOT uvse_collective_goal_member(
                   NEW.voter_membership_id, NEW.voter_id, plan.organization_id,
                   plan.organization_kind, NEW.voted_at, NOT incumbent
               )
               OR uvse_collective_goal_same_person(NEW.voter_id, plan.proposer_id)
               OR uvse_collective_goal_same_person(NEW.voter_id, plan.beneficiary_identity_id)
               OR (NOT incumbent AND (
                   NOT (uvse_collective_goal_same_person(seat.member_user_id, plan.proposer_id)
                        OR uvse_collective_goal_same_person(seat.member_user_id, plan.beneficiary_identity_id))
                   OR EXISTS (
                       SELECT 1 FROM uvse_executive_appointment other
                       WHERE other.organization_id = plan.organization_id AND other.id <> seat.id
                         AND other.state = 'active' AND other.appointed_at <= NEW.voted_at
                         AND uvse_collective_goal_member(
                             other.membership_id, other.member_user_id, plan.organization_id,
                             plan.organization_kind, NEW.voted_at, false
                         )
                         AND uvse_collective_goal_same_person(NEW.voter_id, other.member_user_id)
                   )
               ))
               OR EXISTS (
                   SELECT 1 FROM {_VOTE} previous WHERE previous.plan_id = plan.id
                     AND uvse_collective_goal_same_person(NEW.voter_id, previous.voter_id)
               )
               OR NEW.voter_person_key IS DISTINCT FROM COALESCE(
                   (SELECT person_id FROM uvse_identity_person_binding WHERE identity_id = NEW.voter_id),
                   NEW.voter_id
               ) THEN
                RAISE EXCEPTION 'Collective goal vote is outside current independent seats' USING ERRCODE = '23514';
            END IF;
            IF NOT EXISTS (
                SELECT 1 FROM uvse_audit_record audit
                WHERE audit.id = NEW.audit_record_id AND audit.action = 'finance.collective_goal.plan_voted'
                  AND audit.actor_type = 'user' AND audit.actor_id = NEW.voter_id
                  AND audit.resource_type = 'finance_collective_goal_plan' AND audit.resource_id = plan.id
                  AND audit.scope_id = plan.organization_id AND audit.outcome = 'success'
                  AND audit.details ->> 'terms_sha256' = 'sha256:' || plan.terms_digest
                  AND audit.details -> 'version' = to_jsonb(plan.revision)
                  AND audit.details -> 'amount_minor' = to_jsonb(plan.budget_minor)
                  AND audit.details ->> 'state' = NEW.decision
            ) THEN
                RAISE EXCEPTION 'Collective goal vote lacks matching audit evidence' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE TRIGGER trg_collective_goal_vote_insert
        BEFORE INSERT ON {_VOTE} FOR EACH ROW EXECUTE FUNCTION uvse_collective_goal_vote_insert();
        """
    )
    op.execute(
        """
        CREATE FUNCTION uvse_collective_goal_history_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            RAISE EXCEPTION 'Collective goal business evidence is immutable' USING ERRCODE = '23514';
        END;
        $$;
        """
    )
    for table in (_PLAN, _VOTE):
        op.execute(
            f"CREATE TRIGGER trg_collective_goal_immutable BEFORE UPDATE OR DELETE ON {table} "
            "FOR EACH ROW EXECUTE FUNCTION uvse_collective_goal_history_immutable()"
        )
        op.execute(
            f"CREATE TRIGGER trg_collective_goal_no_truncate BEFORE TRUNCATE ON {table} "
            "FOR EACH STATEMENT EXECUTE FUNCTION uvse_collective_goal_history_immutable()"
        )


def downgrade() -> None:
    op.execute(f"LOCK TABLE {_PLAN}, {_VOTE} IN ACCESS EXCLUSIVE MODE")
    if op.get_bind().scalar(sa.text(f"SELECT 1 FROM {_PLAN} LIMIT 1")):
        raise RuntimeError("Collective goal business evidence must be retained before downgrade.")
    op.drop_table(_VOTE)
    op.drop_table(_PLAN)
    op.execute("DROP FUNCTION uvse_collective_goal_vote_insert()")
    op.execute("DROP FUNCTION uvse_collective_goal_plan_insert()")
    op.execute("DROP FUNCTION uvse_collective_goal_history_immutable()")
    op.execute("DROP FUNCTION uvse_collective_goal_same_person(uuid, uuid)")
    op.execute(
        "DROP FUNCTION uvse_collective_goal_member(uuid, uuid, uuid, text, timestamptz, boolean)"
    )
