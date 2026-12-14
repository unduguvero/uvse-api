"""Retain collective installment budget reservations and independent decisions."""

import sqlalchemy as sa

from alembic import op

revision: str = "0120_collective_installments"
down_revision: str | None = "0116_collective_goal_plan"
branch_labels: str | tuple[str, ...] | None = None
depends_on: str | tuple[str, ...] | None = None

_REQ = "uvse_finance_collective_installment"
_REVIEW = "uvse_finance_collective_installment_decision"
_PLAN = "uvse_finance_collective_goal_plan"
_VOTE = "uvse_finance_collective_goal_plan_vote"
_MAX_MINOR = 9_223_372_036_854_775_807


def upgrade() -> None:
    op.create_table(
        _REQ,
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "goal_id",
            sa.Uuid(),
            sa.ForeignKey("uvse_finance_contribution_program.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column(
            "plan_id", sa.Uuid(), sa.ForeignKey(f"{_PLAN}.id", ondelete="RESTRICT"), nullable=False
        ),
        sa.Column("requester_id", sa.Uuid(), nullable=False),
        sa.Column("requester_membership_id", sa.Uuid(), nullable=False),
        sa.Column(
            "requester_appointment_id",
            sa.Uuid(),
            sa.ForeignKey("uvse_executive_appointment.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("installment_reference_id", sa.Uuid(), nullable=False),
        sa.Column("evidence_reference_id", sa.Uuid(), nullable=False),
        sa.Column("evidence_sha256", sa.String(64), nullable=False),
        sa.Column("purpose", sa.String(300), nullable=False),
        sa.Column("amount_minor", sa.BigInteger(), nullable=False),
        sa.Column("terms_digest", sa.String(64), nullable=False),
        sa.Column("requested_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "audit_record_id",
            sa.Uuid(),
            sa.ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["requester_membership_id", "requester_id"],
            ["uvse_membership.id", "uvse_membership.user_id"],
            name="fk_collective_installment_requester",
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint(
            f"amount_minor BETWEEN 1 AND {_MAX_MINOR}", name=op.f(f"ck_{_REQ}_amount_minor")
        ),
        sa.CheckConstraint(
            "length(btrim(purpose)) BETWEEN 1 AND 300", name=op.f(f"ck_{_REQ}_purpose")
        ),
        sa.CheckConstraint(
            "evidence_sha256 ~ '^[a-f0-9]{64}$'", name=op.f(f"ck_{_REQ}_evidence_digest")
        ),
        sa.CheckConstraint("terms_digest ~ '^[a-f0-9]{64}$'", name=op.f(f"ck_{_REQ}_terms_digest")),
        sa.UniqueConstraint(
            "plan_id", "installment_reference_id", name="uq_collective_installment_ref"
        ),
        sa.UniqueConstraint(
            "plan_id", "evidence_reference_id", name="uq_collective_installment_evidence"
        ),
        sa.UniqueConstraint(
            "plan_id", "evidence_sha256", name="uq_collective_installment_evidence_hash"
        ),
        sa.UniqueConstraint("audit_record_id", name="uq_collective_installment_audit"),
    )
    op.create_index("ix_collective_installment_goal_plan", _REQ, ["goal_id", "plan_id"])
    op.create_table(
        _REVIEW,
        sa.Column(
            "installment_id",
            sa.Uuid(),
            sa.ForeignKey(f"{_REQ}.id", ondelete="RESTRICT"),
            primary_key=True,
        ),
        sa.Column(
            "reviewer_id",
            sa.Uuid(),
            sa.ForeignKey("uvse_identity.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column(
            "reviewer_assignment_id",
            sa.Uuid(),
            sa.ForeignKey("uvse_admin_assignment.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("decision", sa.String(8), nullable=False),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "audit_record_id",
            sa.Uuid(),
            sa.ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "decision IN ('approve', 'decline')", name=op.f(f"ck_{_REVIEW}_decision")
        ),
        sa.UniqueConstraint("audit_record_id", name="uq_collective_installment_decision_audit"),
    )
    op.execute(
        f"""
        CREATE FUNCTION uvse_collective_installment_budget(goal_ref uuid, plan_ref uuid)
        RETURNS numeric STABLE LANGUAGE sql AS $$
            SELECT COALESCE(SUM(request.amount_minor), 0)
            FROM {_REQ} request LEFT JOIN {_REVIEW} review ON review.installment_id = request.id
            WHERE request.goal_id = goal_ref
              AND (review.decision = 'approve' OR
                   (request.plan_id = plan_ref AND review.installment_id IS NULL))
        $$;

        CREATE FUNCTION uvse_collective_installment_plan_current(plan_ref uuid, at_time timestamptz)
        RETURNS boolean STABLE LANGUAGE sql AS $$
            SELECT EXISTS (
                SELECT 1 FROM {_PLAN} plan
                JOIN uvse_finance_contribution_program goal ON goal.id = plan.goal_id
                JOIN uvse_executive_appointment proposer ON proposer.id = plan.proposer_appointment_id
                WHERE plan.id = plan_ref AND goal.program_type = 'organization_goal'
                  AND goal.owner_organization_id = plan.organization_id
                  AND goal.scope_organization_id = plan.organization_id
                  AND goal.state IN ('approved', 'active', 'paused')
                  AND goal.version = plan.goal_version AND goal.proposed_target_minor = plan.goal_target_minor
                  AND goal.beneficiary_identity_id IS NOT DISTINCT FROM plan.beneficiary_identity_id
                  AND goal.beneficiary_organization_id IS NOT DISTINCT FROM plan.beneficiary_organization_id
                  AND (
                      plan.beneficiary_identity_id IS NULL OR uvse_collective_goal_member(
                          plan.beneficiary_membership_id, plan.beneficiary_identity_id,
                          plan.organization_id, plan.organization_kind, at_time, true
                      )
                  )
                  AND proposer.state = 'active' AND proposer.appointed_at <= at_time
                  AND uvse_collective_goal_member(
                      proposer.membership_id, proposer.member_user_id,
                      plan.organization_id, plan.organization_kind, at_time, false
                  )
                  AND NOT EXISTS (
                      SELECT 1 FROM {_PLAN} newer WHERE newer.goal_id = plan.goal_id
                       AND newer.revision > plan.revision
                  )
                  AND 3 = (
                      SELECT COUNT(*) FROM {_VOTE} vote
                      JOIN uvse_executive_appointment seat ON seat.id = vote.office_appointment_id
                      WHERE vote.plan_id = plan.id AND vote.decision = 'approve'
                        AND seat.state = 'active' AND seat.appointed_at <= at_time
                        AND uvse_collective_goal_member(
                            seat.membership_id, seat.member_user_id, plan.organization_id,
                            plan.organization_kind, at_time, false
                        )
                        AND uvse_collective_goal_member(
                            vote.voter_membership_id, vote.voter_id, plan.organization_id,
                            plan.organization_kind, at_time, seat.member_user_id <> vote.voter_id
                        )
                        AND NOT uvse_collective_goal_same_person(vote.voter_id, plan.proposer_id)
                        AND NOT uvse_collective_goal_same_person(vote.voter_id, plan.beneficiary_identity_id)
                        AND NOT EXISTS (
                            SELECT 1 FROM {_VOTE} other WHERE other.plan_id = plan.id
                             AND other.office <> vote.office
                             AND uvse_collective_goal_same_person(vote.voter_id, other.voter_id)
                        )
                        AND vote.voter_person_key = COALESCE(
                            (SELECT person_id FROM uvse_identity_person_binding
                             WHERE identity_id = vote.voter_id), vote.voter_id
                        )
                  )
            )
        $$;

        CREATE FUNCTION uvse_collective_installment_request_insert() RETURNS trigger
        LANGUAGE plpgsql AS $$
        DECLARE
            plan {_PLAN}%ROWTYPE;
            disclosure text;
        BEGIN
            PERFORM id FROM uvse_finance_contribution_program WHERE id = NEW.goal_id FOR UPDATE;
            SELECT * INTO plan FROM {_PLAN} WHERE id = NEW.plan_id;
            IF plan.goal_id IS DISTINCT FROM NEW.goal_id OR NEW.requested_at > clock_timestamp()
              OR NOT uvse_collective_installment_plan_current(plan.id, NEW.requested_at)
              OR NOT EXISTS (
                  SELECT 1 FROM uvse_executive_appointment seat
                  WHERE seat.id = NEW.requester_appointment_id AND seat.state = 'active'
                    AND seat.organization_id = plan.organization_id
                    AND seat.organization_kind = plan.organization_kind
                    AND seat.member_user_id = NEW.requester_id
                    AND seat.membership_id = NEW.requester_membership_id
                    AND seat.appointed_at <= NEW.requested_at
                    AND uvse_collective_goal_member(
                        seat.membership_id, seat.member_user_id, plan.organization_id,
                        plan.organization_kind, NEW.requested_at, false
                    )
              )
              OR uvse_collective_installment_budget(plan.goal_id, plan.id) + NEW.amount_minor > plan.budget_minor
              OR EXISTS (
                  SELECT 1 FROM {_REQ} prior
                  JOIN {_REVIEW} review ON review.installment_id = prior.id
                  WHERE prior.goal_id = plan.goal_id AND review.decision = 'approve'
                    AND (prior.installment_reference_id = NEW.installment_reference_id
                         OR prior.evidence_reference_id = NEW.evidence_reference_id
                         OR prior.evidence_sha256 = NEW.evidence_sha256)
              ) THEN
                RAISE EXCEPTION 'Collective installment lacks current budget or executive authority' USING ERRCODE = '23514';
            END IF;

            disclosure := '[' || array_to_string(ARRAY[
                '"uvse-collective-goal-installment-v1"', to_json(NEW.id)::text,
                to_json(NEW.goal_id)::text, to_json(NEW.plan_id)::text, to_json(plan.terms_digest)::text,
                to_json(NEW.requester_id)::text, to_json(NEW.requester_membership_id)::text,
                to_json(NEW.requester_appointment_id)::text, NEW.amount_minor::text, to_json(NEW.purpose)::text,
                to_json(NEW.installment_reference_id)::text, to_json(NEW.evidence_reference_id)::text,
                to_json(NEW.evidence_sha256)::text
            ], ',') || ']';
            IF NEW.terms_digest IS DISTINCT FROM encode(sha256(convert_to(disclosure, 'UTF8')), 'hex')
               OR NOT EXISTS (
                   SELECT 1 FROM uvse_audit_record audit
                   WHERE audit.id = NEW.audit_record_id AND audit.action = 'finance.collective_installment.requested'
                     AND audit.actor_type = 'user' AND audit.actor_id = NEW.requester_id
                     AND audit.resource_type = 'finance_collective_installment' AND audit.resource_id = NEW.id
                     AND audit.scope_id = plan.organization_id AND audit.outcome = 'success'
                     AND audit.details ->> 'terms_sha256' = 'sha256:' || NEW.terms_digest
                     AND audit.details -> 'version' = to_jsonb(plan.revision)
                     AND audit.details -> 'amount_minor' = to_jsonb(NEW.amount_minor)
                     AND audit.details ->> 'state' = 'requested'
               ) THEN
                RAISE EXCEPTION 'Collective installment lacks matching request evidence' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE TRIGGER trg_collective_installment_request
        BEFORE INSERT ON {_REQ} FOR EACH ROW
        EXECUTE FUNCTION uvse_collective_installment_request_insert();

        CREATE FUNCTION uvse_collective_installment_review_insert() RETURNS trigger
        LANGUAGE plpgsql AS $$
        DECLARE
            request {_REQ}%ROWTYPE;
            plan {_PLAN}%ROWTYPE;
        BEGIN
            SELECT * INTO request FROM {_REQ} WHERE id = NEW.installment_id;
            PERFORM id FROM uvse_finance_contribution_program WHERE id = request.goal_id FOR UPDATE;
            SELECT * INTO plan FROM {_PLAN} WHERE id = request.plan_id;
            IF NEW.decided_at < request.requested_at OR NEW.decided_at > clock_timestamp()
               OR NOT uvse_collective_installment_plan_current(plan.id, NEW.decided_at)
               OR uvse_collective_installment_budget(plan.goal_id, plan.id) > plan.budget_minor
               OR uvse_collective_goal_same_person(NEW.reviewer_id, request.requester_id)
               OR uvse_collective_goal_same_person(NEW.reviewer_id, plan.proposer_id)
               OR uvse_collective_goal_same_person(NEW.reviewer_id, plan.beneficiary_identity_id)
               OR EXISTS (
                   SELECT 1 FROM {_VOTE} vote WHERE vote.plan_id = plan.id
                     AND uvse_collective_goal_same_person(vote.voter_id, NEW.reviewer_id)
               )
               OR NOT EXISTS (
                   SELECT 1 FROM uvse_executive_appointment seat
                   WHERE seat.id = request.requester_appointment_id AND seat.state = 'active'
                     AND uvse_collective_goal_member(
                         seat.membership_id, seat.member_user_id, plan.organization_id,
                         plan.organization_kind, NEW.decided_at, false
                     )
               )
               OR NOT EXISTS (
                   SELECT 1 FROM uvse_admin_assignment assignment
                   JOIN uvse_identity identity ON identity.id = assignment.user_id
                   WHERE assignment.id = NEW.reviewer_assignment_id AND assignment.user_id = NEW.reviewer_id
                     AND assignment.organization_id = plan.organization_id
                     AND assignment.role = CASE WHEN plan.organization_kind = 'cbo'
                          THEN 'cbo_admin' ELSE 'group_leader' END
                     AND assignment.state = 'active' AND assignment.starts_at <= NEW.decided_at
                     AND (assignment.expires_at IS NULL OR assignment.expires_at > NEW.decided_at)
                     AND identity.status = 'active' AND identity.activated_at <= NEW.decided_at
               ) THEN
                RAISE EXCEPTION 'Collective installment lacks current independent financial authority' USING ERRCODE = '23514';
            END IF;
            IF NOT EXISTS (
                SELECT 1 FROM uvse_audit_record audit
                WHERE audit.id = NEW.audit_record_id AND audit.action = 'finance.collective_installment.reviewed'
                  AND audit.actor_type = 'user' AND audit.actor_id = NEW.reviewer_id
                  AND audit.resource_type = 'finance_collective_installment' AND audit.resource_id = request.id
                  AND audit.scope_id = plan.organization_id AND audit.outcome = 'success'
                  AND audit.details ->> 'terms_sha256' = 'sha256:' || request.terms_digest
                  AND audit.details -> 'version' = to_jsonb(plan.revision)
                  AND audit.details -> 'amount_minor' = to_jsonb(request.amount_minor)
                  AND audit.details ->> 'state' = NEW.decision
            ) THEN
                RAISE EXCEPTION 'Collective installment lacks matching decision evidence' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE TRIGGER trg_collective_installment_review
        BEFORE INSERT ON {_REVIEW} FOR EACH ROW
        EXECUTE FUNCTION uvse_collective_installment_review_insert();
        """
    )
    op.execute(
        f"""
        CREATE FUNCTION uvse_collective_plan_keep_approved_budget() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            PERFORM id FROM uvse_finance_contribution_program WHERE id = NEW.goal_id FOR UPDATE;
            -- NULL excludes pending reservations. Prior approvals survive revisions.
            IF NEW.budget_minor < uvse_collective_installment_budget(NEW.goal_id, NULL::uuid) THEN
                RAISE EXCEPTION 'Collective goal budget is below approved installments' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE TRIGGER trg_collective_goal_budget_floor
        BEFORE INSERT ON {_PLAN} FOR EACH ROW
        EXECUTE FUNCTION uvse_collective_plan_keep_approved_budget();

        CREATE FUNCTION uvse_collective_legacy_payout_fence() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE
            prior_cycle uuid;
            new_cycle uuid;
        BEGIN
            IF TG_OP <> 'INSERT' THEN
                prior_cycle := OLD.cycle_id;
            END IF;
            IF TG_OP <> 'DELETE' THEN
                new_cycle := NEW.cycle_id;
            END IF;
            IF EXISTS (
                SELECT 1 FROM uvse_finance_contribution_cycle cycle
                JOIN uvse_finance_contribution_program program ON program.id = cycle.program_id
                WHERE cycle.id IN (prior_cycle, new_cycle) AND program.program_type = 'organization_goal'
            ) THEN
                RAISE EXCEPTION 'Collective goal requires dedicated disbursement' USING ERRCODE = '23514';
            END IF;
            RETURN CASE WHEN TG_OP = 'DELETE' THEN OLD ELSE NEW END;
        END;
        $$;
        CREATE TRIGGER trg_collective_legacy_payout_fence
        BEFORE INSERT OR UPDATE OR DELETE ON uvse_finance_contribution_payout
        FOR EACH ROW EXECUTE FUNCTION uvse_collective_legacy_payout_fence();

        CREATE FUNCTION uvse_collective_legacy_journal_fence() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF NEW.source_type = 'finance.contribution.payout' AND EXISTS (
                SELECT 1 FROM uvse_finance_contribution_payout payout
                JOIN uvse_finance_contribution_cycle cycle ON cycle.id = payout.cycle_id
                JOIN uvse_finance_contribution_program program ON program.id = cycle.program_id
                WHERE payout.id = NEW.source_id AND program.program_type = 'organization_goal'
            ) THEN
                RAISE EXCEPTION 'Collective goal requires dedicated disbursement' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE TRIGGER trg_collective_legacy_journal_fence
        BEFORE INSERT ON uvse_finance_journal_batch
        FOR EACH ROW EXECUTE FUNCTION uvse_collective_legacy_journal_fence();
        """
    )
    for table in (_REQ, _REVIEW):
        op.execute(
            f"CREATE TRIGGER trg_collective_installment_immutable BEFORE UPDATE OR DELETE ON {table} "
            "FOR EACH ROW EXECUTE FUNCTION uvse_collective_goal_history_immutable()"
        )
        op.execute(
            f"CREATE TRIGGER trg_collective_installment_no_truncate BEFORE TRUNCATE ON {table} "
            "FOR EACH STATEMENT EXECUTE FUNCTION uvse_collective_goal_history_immutable()"
        )


def downgrade() -> None:
    op.execute(f"LOCK TABLE {_REQ}, {_REVIEW} IN ACCESS EXCLUSIVE MODE")
    if op.get_bind().scalar(sa.text(f"SELECT 1 FROM {_REQ} LIMIT 1")):
        raise RuntimeError("Collective installment evidence must be retained before downgrade.")
    op.execute(f"DROP TRIGGER trg_collective_goal_budget_floor ON {_PLAN}")
    op.execute("DROP TRIGGER trg_collective_legacy_journal_fence ON uvse_finance_journal_batch")
    op.execute(
        "DROP TRIGGER trg_collective_legacy_payout_fence ON uvse_finance_contribution_payout"
    )
    op.execute("DROP FUNCTION uvse_collective_plan_keep_approved_budget()")
    op.execute("DROP FUNCTION uvse_collective_legacy_journal_fence()")
    op.execute("DROP FUNCTION uvse_collective_legacy_payout_fence()")
    op.drop_table(_REVIEW)
    op.drop_table(_REQ)
    op.execute("DROP FUNCTION uvse_collective_installment_review_insert()")
    op.execute("DROP FUNCTION uvse_collective_installment_request_insert()")
    op.execute("DROP FUNCTION uvse_collective_installment_plan_current(uuid, timestamptz)")
    op.execute("DROP FUNCTION uvse_collective_installment_budget(uuid, uuid)")
