"""Capture immutable source jurisdiction and authorize private review priority.

Revision ID: 0149_finance_emergency_review
Revises: 0147_mgr_cbo_guarantee_void
"""

from collections.abc import Sequence
from uuid import UUID

import sqlalchemy as sa

from alembic import op

revision: str = "0149_finance_emergency_review"
down_revision: str | None = "0147_mgr_cbo_guarantee_void"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_SCOPE = "uvse_finance_emergency_review_scope"
_CASE = "uvse_finance_emergency_review"


def upgrade() -> None:
    def ref(name: str, table: str, *, optional: bool = False) -> sa.Column[UUID]:
        return sa.Column(
            name, sa.Uuid(), sa.ForeignKey(f"{table}.id", ondelete="RESTRICT"), nullable=optional
        )

    op.create_table(
        _SCOPE,
        ref("request_id", "uvse_finance_request"),
        ref("membership_id", "uvse_membership"),
        ref("cbo_id", "uvse_organization"),
        ref("branch_id", "uvse_organization"),
        ref("foundation_id", "uvse_organization"),
        sa.PrimaryKeyConstraint("request_id"),
    )
    op.create_index("ix_finance_emergency_review_scope_branch", _SCOPE, ["branch_id"])
    op.create_table(
        _CASE,
        sa.Column(
            "request_id", sa.Uuid(), sa.ForeignKey(f"{_SCOPE}.request_id", ondelete="RESTRICT")
        ),
        sa.Column("request_revision", sa.Integer(), nullable=False),
        ref("opened_by", "uvse_identity"),
        ref("opening_session_id", "uvse_session"),
        sa.Column("reason_ciphertext", sa.String(2048), nullable=False),
        sa.Column("reason_digest", sa.String(64), nullable=False),
        ref("opened_audit_id", "uvse_audit_record"),
        sa.Column("opened_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("decision", sa.String(16), nullable=True),
        ref("reviewer_id", "uvse_identity", optional=True),
        ref("reviewer_session_id", "uvse_session", optional=True),
        ref("reviewer_assignment_id", "uvse_admin_assignment", optional=True),
        ref("decision_audit_id", "uvse_audit_record", optional=True),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("request_id"),
        sa.UniqueConstraint("opened_audit_id"),
        sa.UniqueConstraint("decision_audit_id"),
        sa.CheckConstraint("request_revision > 0", name=op.f(f"ck_{_CASE}_request_revision")),
        sa.CheckConstraint(
            "reason_digest ~ '^[a-f0-9]{64}$'", name=op.f(f"ck_{_CASE}_reason_digest")
        ),
        sa.CheckConstraint(
            "(decision IS NULL AND reviewer_id IS NULL AND reviewer_session_id IS NULL "
            "AND reviewer_assignment_id IS NULL AND decision_audit_id IS NULL AND decided_at IS NULL) "
            "OR (decision IS NOT NULL AND decision IN ('approved','declined') "
            "AND reviewer_id IS NOT NULL AND reviewer_session_id IS NOT NULL "
            "AND reviewer_assignment_id IS NOT NULL AND decision_audit_id IS NOT NULL "
            "AND decided_at IS NOT NULL AND decided_at >= opened_at)",
            name=op.f(f"ck_{_CASE}_decision"),
        ),
    )
    op.execute("""
        CREATE FUNCTION uvse_finance_emergency_live_scope(request_ref uuid, as_of timestamptz)
        RETURNS TABLE(membership_id uuid, cbo_id uuid, branch_id uuid, foundation_id uuid)
        LANGUAGE sql STABLE AS $$
            SELECT member.id, cbo.id, branch.id, foundation.id
            FROM uvse_finance_request r
            JOIN uvse_executive_appointment executive ON executive.id = r.requester_appointment_id
              AND executive.member_user_id = r.requester_id
              AND executive.organization_id = r.source_organization_id
              AND executive.organization_kind = r.source_kind
              AND executive.state = 'active' AND executive.appointed_at <= as_of
              AND (executive.revoked_at IS NULL OR executive.revoked_at > as_of)
            JOIN uvse_membership member ON member.id = executive.membership_id
              AND member.user_id = r.requester_id AND member.state = 'active'
              AND member.starts_at <= as_of AND (member.expires_at IS NULL OR member.expires_at > as_of)
            JOIN uvse_identity requester ON requester.id = r.requester_id AND requester.status = 'active'
              AND requester.activated_at <= as_of
            JOIN uvse_organization cbo ON cbo.id = member.cbo_id
              AND cbo.kind = 'cbo' AND cbo.state = 'active'
            JOIN uvse_organization branch ON branch.id = cbo.parent_id
              AND branch.kind = 'branch' AND branch.state = 'active'
            JOIN uvse_organization foundation ON foundation.id = branch.parent_id
              AND foundation.kind = 'foundation' AND foundation.state = 'active'
              AND foundation.parent_id IS NULL
            JOIN uvse_organization source ON source.id = r.source_organization_id
              AND source.kind = r.source_kind AND source.state = 'active'
            WHERE r.id = request_ref AND r.requester_audience = 'client'
              AND ((source.kind = 'cbo' AND source.id = cbo.id) OR
                   (source.kind = 'group' AND source.id = member.group_id AND source.parent_id = cbo.id));
        $$;

        CREATE FUNCTION uvse_finance_capture_emergency_scope() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            IF NEW.source_type = 'finance.request' THEN
                INSERT INTO uvse_finance_emergency_review_scope (
                    request_id, membership_id, cbo_id, branch_id, foundation_id
                )
                SELECT r.id, current.membership_id, current.cbo_id, current.branch_id, current.foundation_id
                FROM uvse_finance_request r
                JOIN uvse_audit_record created ON created.id = r.created_audit_id
                CROSS JOIN LATERAL uvse_finance_emergency_live_scope(r.id, r.created_at) current
                WHERE r.id = NEW.source_id AND r.operation = 'internal_transfer'
                  AND r.state = 'pending_approval' AND r.revision = 1 AND r.required_approvals > 0
                  AND r.source_wallet_id = NEW.wallet_id AND r.total_debit_minor = NEW.amount_minor
                  AND r.expires_at = NEW.expires_at
                  AND created.action = 'finance.transfer.requested'
                  AND created.resource_type = 'finance_request' AND created.resource_id = r.id
                  AND created.actor_type = 'user' AND created.actor_id = r.requester_id
                  AND created.scope_id = r.source_organization_id AND created.outcome = 'success'
                  AND created.occurred_at = transaction_timestamp();
            END IF;
            RETURN NEW;
        END;
        $$;

        CREATE TRIGGER uvse_finance_capture_emergency_scope
          AFTER INSERT ON uvse_finance_hold FOR EACH ROW
          EXECUTE FUNCTION uvse_finance_capture_emergency_scope();

        CREATE FUNCTION uvse_finance_emergency_scope_fence() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP = 'INSERT' AND pg_trigger_depth() > 1 THEN
                RETURN NEW;
            END IF;
            RAISE EXCEPTION 'Original emergency review scope is immutable' USING ERRCODE = '23514';
        END;
        $$;

        CREATE TRIGGER uvse_finance_emergency_scope_fence
          BEFORE INSERT OR UPDATE OR DELETE ON uvse_finance_emergency_review_scope FOR EACH ROW
          EXECUTE FUNCTION uvse_finance_emergency_scope_fence();
        CREATE TRIGGER uvse_finance_emergency_scope_no_truncate
          BEFORE TRUNCATE ON uvse_finance_emergency_review_scope FOR EACH STATEMENT
          EXECUTE FUNCTION uvse_finance_emergency_scope_fence();
    """)
    _install_eligibility()
    _install_case_guard()


def _install_eligibility() -> None:
    op.execute("""
        CREATE FUNCTION uvse_finance_emergency_eligible(request_ref uuid, exact_revision integer, as_of timestamptz)
        RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT EXISTS (
                SELECT 1
                FROM uvse_finance_request r
                JOIN uvse_finance_emergency_review_scope orig ON orig.request_id = r.id
                JOIN LATERAL uvse_finance_emergency_live_scope(r.id, as_of) current
                  ON (current.membership_id, current.cbo_id, current.branch_id, current.foundation_id)
                   = (orig.membership_id, orig.cbo_id, orig.branch_id, orig.foundation_id)
                JOIN uvse_finance_wallet source ON source.id = r.source_wallet_id
                  AND source.organization_id = r.source_organization_id
                  AND source.organization_kind = r.source_kind
                  AND source.purpose = 'general' AND source.currency = 'KES' AND source.state = 'active'
                JOIN uvse_finance_account account ON account.id = source.ledger_account_id
                  AND account.code = 'wallet:organization:' || source.organization_id::text || chr(58) || 'general'
                  AND account.account_type = 'liability' AND account.normal_side = 'credit'
                  AND account.currency = 'KES' AND account.state = 'active'
                JOIN uvse_finance_hold h ON h.source_type = 'finance.request' AND h.source_id = r.id
                  AND h.wallet_id = source.id AND h.state = 'active' AND h.amount_minor = r.total_debit_minor
                  AND h.expires_at = r.expires_at
                JOIN uvse_finance_wallet_balance balance ON balance.wallet_id = source.id
                  AND balance.held_minor >= h.amount_minor
                JOIN uvse_finance_quote quote ON quote.id = r.quote_id AND quote.state = 'consumed'
                  AND quote.actor_id = r.requester_id AND quote.source_wallet_id = r.source_wallet_id
                  AND quote.destination_wallet_id = r.destination_wallet_id
                  AND quote.operation = r.operation AND quote.snapshot_digest = r.snapshot_digest
                  AND quote.amount_minor = r.amount_minor AND quote.platform_fee_minor = r.platform_fee_minor
                  AND quote.total_debit_minor = r.total_debit_minor
                  AND quote.approval_policy_id = r.approval_policy_id
                  AND quote.approval_policy_version = r.approval_policy_version
                  AND quote.required_source_approvals = r.required_approvals
                WHERE r.id = request_ref AND r.revision = exact_revision AND r.expires_at > as_of
                  AND r.operation = 'internal_transfer' AND r.state = 'pending_approval'
                  AND r.journal_batch_id IS NULL AND r.settled_audit_id IS NULL
                  AND NOT EXISTS (
                      SELECT 1 FROM uvse_finance_approval_decision d
                      WHERE d.request_id = r.id AND d.decision <> 'approved'
                  )
                  AND r.required_approvals > (
                      SELECT count(*) FROM uvse_finance_approval_decision d WHERE d.request_id = r.id
                  )
                  AND EXISTS (
                      SELECT 1 FROM uvse_finance_request_allocation l
                      WHERE l.request_id = r.id AND l.leg_number = 0
                        AND l.destination_wallet_id = r.destination_wallet_id
                  )
                  AND r.amount_minor = (
                      SELECT sum(l.amount_minor) FROM uvse_finance_request_allocation l
                      WHERE l.request_id = r.id
                  )
                  AND NOT EXISTS (
                      SELECT 1
                      FROM uvse_finance_request_allocation l
                      JOIN uvse_finance_wallet wallet ON wallet.id = l.destination_wallet_id
                      LEFT JOIN uvse_finance_quote_allocation original_leg ON original_leg.quote_id = quote.id
                        AND original_leg.destination_wallet_id = l.destination_wallet_id
                        AND original_leg.leg_number = l.leg_number AND original_leg.amount_minor = l.amount_minor
                      LEFT JOIN uvse_identity payee ON payee.id = wallet.identity_id
                      LEFT JOIN uvse_profile profile ON profile.user_id = payee.id
                      LEFT JOIN uvse_finance_account account ON account.id = wallet.ledger_account_id
                        AND account.code = 'wallet:identity:' || wallet.identity_id::text || chr(58) || 'personal'
                        AND account.account_type = 'liability' AND account.normal_side = 'credit'
                        AND account.currency = 'KES' AND account.state = 'active'
                      WHERE l.request_id = r.id AND (
                          original_leg.id IS NULL OR account.id IS NULL
                          OR wallet.state <> 'active' OR wallet.currency <> 'KES'
                          OR wallet.purpose <> 'personal' OR payee.id IS NULL
                          OR payee.id = r.requester_id OR profile.user_id IS NULL
                          OR payee.status <> 'active' OR payee.activated_at IS NULL OR payee.activated_at > as_of
                          OR NOT EXISTS (
                              SELECT 1 FROM uvse_membership m
                              WHERE m.user_id = payee.id AND m.cbo_id = orig.cbo_id
                                AND (r.source_kind = 'cbo' OR m.group_id = r.source_organization_id)
                                AND m.state = 'active' AND m.starts_at <= as_of
                                AND (m.expires_at IS NULL OR m.expires_at > as_of)
                          )
                      )
                  )
            );
        $$;

        CREATE FUNCTION uvse_finance_emergency_conflicts(request_ref uuid, as_of timestamptz)
        RETURNS TABLE(identity_id uuid) LANGUAGE sql STABLE AS $$
            SELECT r.requester_id FROM uvse_finance_request r WHERE r.id = request_ref
            UNION
            SELECT w.identity_id FROM uvse_finance_request_allocation l
            JOIN uvse_finance_wallet w ON w.id = l.destination_wallet_id
            WHERE l.request_id = request_ref AND w.identity_id IS NOT NULL
            UNION
            SELECT d.approver_id FROM uvse_finance_approval_decision d WHERE d.request_id = request_ref
            UNION
            SELECT a.user_id FROM uvse_finance_request r
            JOIN uvse_admin_assignment a ON a.organization_id = r.source_organization_id
              AND a.role = CASE WHEN r.source_kind = 'group' THEN 'group_leader' ELSE 'cbo_admin' END
              AND a.state = 'active' AND a.starts_at <= as_of
              AND (a.expires_at IS NULL OR a.expires_at > as_of)
            WHERE r.id = request_ref;
        $$;

        CREATE FUNCTION uvse_finance_emergency_independent(
            request_ref uuid, reviewer_ref uuid, assignment_ref uuid, as_of timestamptz
        ) RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT EXISTS (
                SELECT 1
                FROM uvse_finance_emergency_review_scope orig
                JOIN uvse_admin_assignment a ON a.id = assignment_ref AND a.user_id = reviewer_ref
                  AND a.organization_id = orig.branch_id AND a.role = 'branch_admin'
                  AND a.state = 'active' AND a.starts_at <= as_of
                  AND (a.expires_at IS NULL OR a.expires_at > as_of)
                JOIN uvse_organization branch ON branch.id = orig.branch_id AND branch.kind = 'branch'
                  AND branch.state = 'active' AND branch.parent_id = orig.foundation_id
                JOIN uvse_organization foundation ON foundation.id = orig.foundation_id
                  AND foundation.kind = 'foundation' AND foundation.state = 'active'
                  AND foundation.parent_id IS NULL
                JOIN uvse_identity reviewer ON reviewer.id = a.user_id
                  AND reviewer.status = 'active' AND reviewer.activated_at <= as_of
                JOIN uvse_finance_request payment ON payment.id = orig.request_id
                LEFT JOIN uvse_identity_person_binding reviewer_person ON reviewer_person.identity_id = reviewer_ref
                WHERE orig.request_id = request_ref
                  AND coalesce(reviewer_person.person_id, reviewer_ref) <> payment.requester_person_key
                  AND NOT EXISTS (
                      SELECT 1 FROM uvse_finance_approval_decision d
                      WHERE d.request_id = request_ref
                        AND d.approver_person_key = coalesce(reviewer_person.person_id, reviewer_ref)::text
                  ) AND NOT EXISTS (
                    SELECT 1 FROM uvse_finance_emergency_conflicts(request_ref, as_of) person
                    WHERE person.identity_id = reviewer_ref OR EXISTS (
                        SELECT 1 FROM uvse_identity_person_binding mine
                        JOIN uvse_identity_person_binding other ON other.person_id = mine.person_id
                        WHERE mine.identity_id = reviewer_ref AND other.identity_id = person.identity_id
                    ) OR EXISTS (
                        SELECT 1 FROM uvse_identity_person_event mine
                        JOIN uvse_identity_person_event other ON other.person_id = mine.person_id
                        WHERE mine.identity_id = reviewer_ref AND mine.event_type = 'linked'
                          AND other.identity_id = person.identity_id AND other.event_type = 'linked'
                    )
                )
            );
        $$;

        CREATE FUNCTION uvse_finance_emergency_priority(request_ref uuid, as_of timestamptz)
        RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT EXISTS (
                SELECT 1 FROM uvse_finance_emergency_review c
                WHERE c.request_id = request_ref AND c.decision = 'approved'
                  AND uvse_finance_emergency_eligible(request_ref, c.request_revision, as_of)
                  AND uvse_finance_emergency_independent(
                      request_ref, c.reviewer_id, c.reviewer_assignment_id, as_of
                  )
            );
        $$;
    """)


def _install_case_guard() -> None:
    op.execute("""
        CREATE FUNCTION uvse_finance_emergency_case_fence() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE
            r uvse_finance_request%ROWTYPE;
            orig uvse_finance_emergency_review_scope%ROWTYPE;
            session_ref uuid;
            actor_ref uuid;
            audit_ref uuid;
            audit_action text;
            clock_at timestamptz;
        BEGIN
            IF TG_OP NOT IN ('INSERT', 'UPDATE') THEN
                RAISE EXCEPTION 'Emergency review history is immutable' USING ERRCODE = '23514';
            END IF;
            IF TG_OP = 'INSERT' THEN
                IF NEW.decision IS NOT NULL THEN
                    RAISE EXCEPTION 'Emergency review must be opened before decision' USING ERRCODE = '23514';
                END IF;
                session_ref := NEW.opening_session_id;
                actor_ref := NEW.opened_by;
                audit_ref := NEW.opened_audit_id;
                audit_action := 'finance.emergency_review.opened';
            ELSE
                IF OLD.decision IS NOT NULL OR NEW.decision IS NULL
                   OR (to_jsonb(NEW) - ARRAY['decision', 'reviewer_id', 'reviewer_session_id',
                          'reviewer_assignment_id', 'decision_audit_id', 'decided_at'])
                    IS DISTINCT FROM
                      (to_jsonb(OLD) - ARRAY['decision', 'reviewer_id', 'reviewer_session_id',
                          'reviewer_assignment_id', 'decision_audit_id', 'decided_at']) THEN
                    RAISE EXCEPTION 'Emergency review history is immutable' USING ERRCODE = '23514';
                END IF;
                session_ref := NEW.reviewer_session_id;
                actor_ref := NEW.reviewer_id;
                audit_ref := NEW.decision_audit_id;
                audit_action := CASE NEW.decision WHEN 'approved' THEN 'finance.emergency_review.approved'
                   WHEN 'declined' THEN 'finance.emergency_review.declined' END;
            END IF;

            SELECT * INTO r FROM uvse_finance_request WHERE id = NEW.request_id FOR UPDATE NOWAIT;
            SELECT * INTO orig FROM uvse_finance_emergency_review_scope WHERE request_id = r.id;
            IF r.id IS NULL OR orig.request_id IS NULL THEN
                RAISE EXCEPTION 'Emergency review has no original request jurisdiction' USING ERRCODE = '23514';
            END IF;
            PERFORM org.id FROM uvse_organization org
              WHERE org.id IN (r.source_organization_id, orig.cbo_id, orig.branch_id, orig.foundation_id)
              ORDER BY org.id FOR SHARE NOWAIT;
            PERFORM ep.id FROM uvse_executive_appointment ep
              WHERE ep.id = r.requester_appointment_id FOR SHARE NOWAIT;
            PERFORM w.id FROM uvse_finance_wallet w
              WHERE w.id = r.source_wallet_id OR w.id IN (
                  SELECT l.destination_wallet_id FROM uvse_finance_request_allocation l WHERE l.request_id = r.id
              )
              ORDER BY w.id FOR SHARE NOWAIT;
            PERFORM a.id FROM uvse_finance_account a
              WHERE a.id IN (
                  SELECT w.ledger_account_id FROM uvse_finance_wallet w
                  WHERE w.id = r.source_wallet_id OR w.id IN (
                      SELECT l.destination_wallet_id FROM uvse_finance_request_allocation l WHERE l.request_id = r.id
                  )
              )
              ORDER BY a.id FOR SHARE NOWAIT;
            PERFORM h.id FROM uvse_finance_hold h
              WHERE h.source_type = 'finance.request' AND h.source_id = r.id FOR SHARE NOWAIT;
            PERFORM balance.wallet_id FROM uvse_finance_wallet_balance balance
              WHERE balance.wallet_id = r.source_wallet_id FOR SHARE NOWAIT;
            PERFORM m.id FROM uvse_membership m
              WHERE m.id = orig.membership_id OR (m.cbo_id = orig.cbo_id AND m.user_id IN (
                  SELECT w.identity_id FROM uvse_finance_request_allocation l
                  JOIN uvse_finance_wallet w ON w.id = l.destination_wallet_id WHERE l.request_id = r.id
              ))
              ORDER BY m.id FOR SHARE NOWAIT;
            IF TG_OP = 'UPDATE' THEN
                PERFORM a.id FROM uvse_admin_assignment a
                  WHERE a.id = NEW.reviewer_assignment_id FOR SHARE NOWAIT;
            END IF;
            PERFORM s.id FROM uvse_session s WHERE s.id = session_ref FOR SHARE NOWAIT;
            PERFORM i.id FROM uvse_identity i
              WHERE i.id = actor_ref OR i.id IN (
                  SELECT disputed.identity_id FROM uvse_finance_emergency_conflicts(r.id, clock_timestamp()) disputed
              )
              ORDER BY i.id FOR SHARE NOWAIT;
            clock_at := clock_timestamp();
            IF NOT uvse_finance_emergency_eligible(r.id, NEW.request_revision, clock_at) THEN
                RAISE EXCEPTION 'Emergency review requires the exact eligible pending request' USING ERRCODE = '23514';
            END IF;
            IF NOT EXISTS (
                SELECT 1 FROM uvse_session s JOIN uvse_identity i ON i.id = s.user_id
                WHERE s.id = session_ref AND s.user_id = actor_ref AND s.purpose = 'business'
                  AND s.created_at <= clock_at AND s.expires_at > clock_at AND s.revoked_at IS NULL
                  AND i.security_version = s.security_version AND i.status = 'active'
                  AND i.activated_at <= clock_at
                  AND ((TG_OP = 'INSERT' AND s.audience = 'client' AND s.membership_id = orig.membership_id
                            AND actor_ref = r.requester_id)
                    OR (TG_OP = 'UPDATE' AND s.audience = 'admin'
                            AND s.assignment_id = NEW.reviewer_assignment_id))
            ) THEN
                RAISE EXCEPTION 'Emergency review session is unavailable' USING ERRCODE = '23514';
            END IF;
            IF TG_OP = 'UPDATE' THEN
                IF NOT uvse_finance_emergency_independent(
                    r.id, actor_ref, NEW.reviewer_assignment_id, clock_at
                ) THEN
                    RAISE EXCEPTION 'Emergency review requires independent Branch authority' USING ERRCODE = '23514';
                END IF;
                IF NOT EXISTS (
                    SELECT 1 FROM uvse_mfa_session_proof p
                    JOIN uvse_mfa_factor f ON f.id = p.factor_id AND f.user_id = p.user_id
                      AND f.state = 'verified' AND f.revision = p.factor_revision
                    JOIN uvse_session s ON s.id = p.session_id AND s.security_version = p.security_version
                    WHERE p.session_id = session_ref AND p.user_id = actor_ref
                      AND p.audience = 'admin' AND p.method = 'totp'
                      AND p.verified_at <= clock_at AND p.verified_at + interval '5 minutes' > clock_at
                    FOR SHARE OF f, p NOWAIT
                ) THEN
                    RAISE EXCEPTION 'Emergency review requires recent Admin TOTP' USING ERRCODE = '23514';
                END IF;
                NEW.decided_at := clock_at;
            ELSE
                NEW.opened_at := clock_at;
            END IF;
            IF NOT EXISTS (
                SELECT 1 FROM uvse_audit_record a WHERE a.id = audit_ref
                  AND a.actor_type = 'user' AND a.actor_id = actor_ref
                  AND a.resource_type = 'finance_emergency_review' AND a.resource_id = r.id
                  AND a.scope_id = orig.branch_id AND a.action = audit_action AND a.outcome = 'success'
                  AND a.occurred_at = transaction_timestamp()
                  AND a.details->'version' = to_jsonb(NEW.request_revision)
                  AND (TG_OP = 'INSERT' OR a.details->>'assignment_id' = NEW.reviewer_assignment_id::text)
            ) THEN
                RAISE EXCEPTION 'Emergency review requires exact immutable audit evidence' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;

        CREATE TRIGGER uvse_finance_emergency_case_fence
          BEFORE INSERT OR UPDATE OR DELETE ON uvse_finance_emergency_review FOR EACH ROW
          EXECUTE FUNCTION uvse_finance_emergency_case_fence();
        CREATE TRIGGER uvse_finance_emergency_case_no_truncate
          BEFORE TRUNCATE ON uvse_finance_emergency_review FOR EACH STATEMENT
          EXECUTE FUNCTION uvse_finance_emergency_case_fence();
    """)


def downgrade() -> None:
    op.execute("""
        DO $$ BEGIN
            IF EXISTS (SELECT 1 FROM uvse_finance_emergency_review_scope) THEN
                RAISE EXCEPTION 'Emergency review history must be retained' USING ERRCODE = '23514';
            END IF;
        END $$;
    """)
    op.execute("DROP TRIGGER uvse_finance_capture_emergency_scope ON uvse_finance_hold")
    op.execute("DROP FUNCTION uvse_finance_capture_emergency_scope()")
    op.execute("DROP FUNCTION uvse_finance_emergency_priority(uuid, timestamptz)")
    op.drop_table(_CASE)
    op.execute("DROP FUNCTION uvse_finance_emergency_case_fence()")
    op.execute("DROP FUNCTION uvse_finance_emergency_independent(uuid, uuid, uuid, timestamptz)")
    op.execute("DROP FUNCTION uvse_finance_emergency_conflicts(uuid, timestamptz)")
    op.execute("DROP FUNCTION uvse_finance_emergency_eligible(uuid, integer, timestamptz)")
    op.drop_table(_SCOPE)
    op.execute("DROP FUNCTION uvse_finance_emergency_scope_fence()")
    op.execute("DROP FUNCTION uvse_finance_emergency_live_scope(uuid, timestamptz)")
