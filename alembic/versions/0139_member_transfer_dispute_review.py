"""Retain independent review and revocable assent for an exact disputed transfer leg."""

from collections.abc import Sequence
from uuid import UUID

import sqlalchemy as sa

from alembic import op

revision: str = "0139_member_transfer_review"
down_revision: str | None = "0138_member_transfer_dispute"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_DISPUTE = "uvse_finance_transfer_dispute"
_SCOPE = "uvse_finance_transfer_dispute_scope"
_REVIEW = "uvse_finance_transfer_dispute_review"
_CONSENT = "uvse_finance_transfer_dispute_consent"
_REVOCATION = "uvse_finance_transfer_dispute_revocation"


def _ref(name: str, table: str, *, key: str = "id", primary: bool = False) -> sa.Column[UUID]:
    return sa.Column(
        name,
        sa.Uuid(),
        sa.ForeignKey(f"{table}.{key}", ondelete="RESTRICT"),
        nullable=False,
        primary_key=primary,
    )


def _audit() -> sa.Column[UUID]:
    return sa.Column(
        "audit_id",
        sa.Uuid(),
        sa.ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"),
        nullable=False,
        unique=True,
    )


def _digest_constraint(name: str = "terms_sha256") -> sa.CheckConstraint:
    return sa.CheckConstraint(f"{name} ~ '^[0-9a-f]{{64}}$'", name="digest")


def upgrade() -> None:
    op.create_table(
        _SCOPE,
        _ref("dispute_id", _DISPUTE, primary=True),
        sa.Column("provenance_sha256", sa.String(64), nullable=True),
        _digest_constraint("provenance_sha256"),
    )
    op.create_table(
        _REVIEW,
        _ref("dispute_id", _DISPUTE, primary=True),
        _ref("reviewer_id", "uvse_identity"),
        _ref("reviewer_assignment_id", "uvse_admin_assignment"),
        _ref("scope_id", "uvse_organization"),
        sa.Column("decision", sa.String(12), nullable=False),
        _ref("approval_policy_id", "uvse_finance_approval_policy"),
        sa.Column("terms_sha256", sa.String(64), nullable=False),
        _ref("actor_session_id", "uvse_session"),
        sa.Column("reviewed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        _audit(),
        sa.CheckConstraint("decision IN ('approved','declined')", name="decision"),
        sa.CheckConstraint("expires_at > reviewed_at", name="expiry"),
        _digest_constraint(),
    )
    op.create_table(
        _CONSENT,
        _ref("dispute_id", _REVIEW, key="dispute_id", primary=True),
        _ref("recipient_id", "uvse_identity"),
        _ref("source_wallet_id", "uvse_finance_wallet"),
        _ref("destination_wallet_id", "uvse_finance_wallet"),
        sa.Column("decision", sa.String(12), nullable=False),
        sa.Column("amount_minor", sa.BigInteger(), nullable=False),
        sa.Column("terms_sha256", sa.String(64), nullable=False),
        _ref("actor_session_id", "uvse_session"),
        sa.Column("authorized_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        _audit(),
        sa.CheckConstraint("decision IN ('authorized','declined')", name="decision"),
        sa.CheckConstraint("expires_at > authorized_at", name="expiry"),
        sa.CheckConstraint("amount_minor > 0", name="amount"),
        _digest_constraint(),
    )
    op.create_table(
        _REVOCATION,
        _ref("dispute_id", _CONSENT, key="dispute_id", primary=True),
        _ref("recipient_id", "uvse_identity"),
        sa.Column("terms_sha256", sa.String(64), nullable=False),
        _ref("actor_session_id", "uvse_session"),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=False),
        _audit(),
        _digest_constraint(),
    )
    _scope_functions()
    _decision_functions()
    _install_guards()


def _scope_functions() -> None:
    op.execute("""
        CREATE FUNCTION uvse_finance_transfer_dispute_digest(material text[])
        RETURNS text LANGUAGE sql IMMUTABLE STRICT AS $$
            SELECT encode(sha256(convert_to(array_to_string(material, '|'), 'UTF8')), 'hex')
        $$;

        -- Any overlapping membership whose state at transfer time cannot be reconstructed
        -- makes legacy routing ambiguous. Group transfers preserve the same CBO ancestry.
        CREATE FUNCTION uvse_finance_transfer_dispute_history(subject uuid, settled timestamptz)
        RETURNS TABLE (member_id uuid, cbo_id uuid, branch_id uuid, foundation_id uuid,
                       proved boolean)
        LANGUAGE sql STABLE AS $$
            SELECT member.id, cbo.id, branch.id, foundation.id, (
                cbo.id IS NOT NULL AND branch.id IS NOT NULL AND foundation.id IS NOT NULL
                AND (
                    last_state.state = 'active'
                    OR (last_state.state IS NULL AND member.state = 'active' AND member.version = 1)
                )
            ) IS TRUE
            FROM uvse_membership member
            LEFT JOIN uvse_organization cbo
              ON cbo.id = member.cbo_id AND cbo.kind = 'cbo' AND cbo.state = 'active'
             AND cbo.created_at <= settled
            LEFT JOIN uvse_organization branch
              ON branch.id = cbo.parent_id AND branch.kind = 'branch' AND branch.state = 'active'
             AND branch.created_at <= settled
            LEFT JOIN uvse_organization foundation
              ON foundation.id = branch.parent_id AND foundation.kind = 'foundation'
             AND foundation.state = 'active' AND foundation.created_at <= settled
            LEFT JOIN LATERAL (
                SELECT audit.details ->> 'state' AS state
                FROM uvse_audit_record audit
                WHERE audit.resource_type = 'membership' AND audit.resource_id = member.id
                  AND audit.outcome = 'success' AND audit.occurred_at <= settled
                  AND audit.action IN ('memberships.manage', 'membership.approved', 'onboarding.placement_activated',
                      'membership.rejected', 'memberships.suspend', 'memberships.reactivate',
                      'memberships.end')
                ORDER BY audit.occurred_at DESC, audit.id DESC LIMIT 1
            ) last_state ON true
            WHERE member.user_id = subject AND member.starts_at <= settled
              AND (member.expires_at IS NULL OR member.expires_at > settled)
              AND (member.revoked_at IS NULL OR member.revoked_at > settled)
        $$;

        CREATE FUNCTION uvse_finance_transfer_dispute_scope_candidate(dispute_ref uuid)
        RETURNS TABLE (sender_id uuid, recipient_id uuid, source_wallet_id uuid,
            destination_wallet_id uuid, amount_minor bigint, original_batch_id uuid,
            settled_at timestamptz, sender_membership_id uuid, recipient_membership_id uuid,
            sender_cbo_id uuid, recipient_cbo_id uuid, sender_branch_id uuid,
            recipient_branch_id uuid, foundation_id uuid, scope_id uuid, scope_kind text,
            provenance_sha256 text)
        LANGUAGE sql STABLE AS $$
            WITH original AS (
                SELECT dispute.*, transfer.source_wallet_id, leg.recipient_id, leg.settled_at
                FROM uvse_finance_transfer_dispute dispute
                JOIN uvse_finance_request transfer ON transfer.id = dispute.transfer_id
                CROSS JOIN LATERAL uvse_finance_member_transfer_leg(
                    dispute.transfer_id, dispute.destination_wallet_id, dispute.opened_by
                ) leg
                WHERE dispute.id = dispute_ref AND dispute.original_batch_id = leg.batch_id
                  AND dispute.amount_minor = leg.amount_minor
            ), sender_path AS (
                SELECT path.* FROM original
                CROSS JOIN LATERAL uvse_finance_transfer_dispute_history(
                    original.opened_by, original.settled_at
                ) path
            ), recipient_path AS (
                SELECT path.* FROM original
                CROSS JOIN LATERAL uvse_finance_transfer_dispute_history(
                    original.recipient_id, original.settled_at
                ) path
            )
            SELECT original.opened_by, original.recipient_id, original.source_wallet_id,
                original.destination_wallet_id, original.amount_minor, original.original_batch_id,
                original.settled_at, sender.member_id, recipient.member_id, sender.cbo_id, recipient.cbo_id,
                sender.branch_id, recipient.branch_id, sender.foundation_id,
                CASE WHEN sender.branch_id = recipient.branch_id THEN sender.branch_id
                     ELSE sender.foundation_id END,
                CASE WHEN sender.branch_id = recipient.branch_id THEN 'branch' ELSE 'foundation' END,
                uvse_finance_transfer_dispute_digest(ARRAY[
                    'uvse_transfer_dispute_original_v1', original.id::text,
                    original.transfer_id::text, original.original_batch_id::text,
                    original.opened_by::text, original.recipient_id::text,
                    original.source_wallet_id::text, original.destination_wallet_id::text,
                    original.amount_minor::text, extract(epoch FROM original.settled_at)::text,
                    sender.member_id::text, recipient.member_id::text, sender.cbo_id::text,
                    recipient.cbo_id::text, sender.branch_id::text, recipient.branch_id::text,
                    sender.foundation_id::text
                ])
            FROM original CROSS JOIN sender_path sender CROSS JOIN recipient_path recipient
            WHERE (SELECT count(*) FROM sender_path) = 1 AND (SELECT count(*) FROM recipient_path) = 1
              AND sender.proved AND recipient.proved AND sender.foundation_id = recipient.foundation_id
        $$;

        CREATE FUNCTION uvse_finance_transfer_dispute_provenance(dispute_ref uuid)
        RETURNS TABLE (sender_id uuid, recipient_id uuid, source_wallet_id uuid,
            destination_wallet_id uuid, amount_minor bigint, original_batch_id uuid,
            settled_at timestamptz, sender_membership_id uuid, recipient_membership_id uuid,
            sender_cbo_id uuid, recipient_cbo_id uuid, sender_branch_id uuid,
            recipient_branch_id uuid, foundation_id uuid, scope_id uuid, scope_kind text,
            provenance_sha256 text)
        LANGUAGE sql STABLE AS $$
            SELECT candidate.*
            FROM uvse_finance_transfer_dispute_scope_candidate(dispute_ref) candidate
            JOIN uvse_finance_transfer_dispute_scope retained
              ON retained.dispute_id = dispute_ref
             AND retained.provenance_sha256 = candidate.provenance_sha256
        $$;

        CREATE FUNCTION uvse_finance_transfer_dispute_lock_provenance(dispute_ref uuid)
        RETURNS void LANGUAGE plpgsql AS $$
        DECLARE facts record;
        BEGIN
            PERFORM 1 FROM uvse_finance_transfer_dispute WHERE id = dispute_ref FOR UPDATE NOWAIT;
            SELECT * INTO facts FROM uvse_finance_transfer_dispute_provenance(dispute_ref);
            IF NOT FOUND THEN RETURN; END IF;
            PERFORM id FROM uvse_membership
                WHERE user_id IN (facts.sender_id, facts.recipient_id) ORDER BY id FOR SHARE NOWAIT;
            PERFORM id FROM uvse_organization
                WHERE id IN (facts.sender_cbo_id, facts.recipient_cbo_id, facts.sender_branch_id,
                             facts.recipient_branch_id, facts.foundation_id)
                   OR id IN (SELECT group_id FROM uvse_membership
                             WHERE id IN (facts.sender_membership_id, facts.recipient_membership_id))
                ORDER BY id FOR SHARE NOWAIT;
        END;
        $$;

        CREATE FUNCTION uvse_finance_capture_transfer_dispute_scope() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            INSERT INTO uvse_finance_transfer_dispute_scope (dispute_id, provenance_sha256)
            SELECT NEW.id, (
                SELECT candidate.provenance_sha256
                FROM uvse_finance_transfer_dispute_scope_candidate(NEW.id) candidate
            );
            RETURN NEW;
        END;
        $$;

        INSERT INTO uvse_finance_transfer_dispute_scope (dispute_id, provenance_sha256)
        SELECT dispute.id, candidate.provenance_sha256
        FROM uvse_finance_transfer_dispute dispute
        LEFT JOIN LATERAL uvse_finance_transfer_dispute_scope_candidate(dispute.id) candidate ON true;

        CREATE TRIGGER finance_transfer_dispute_capture_scope
            AFTER INSERT ON uvse_finance_transfer_dispute
            FOR EACH ROW EXECUTE FUNCTION uvse_finance_capture_transfer_dispute_scope();

        CREATE FUNCTION uvse_finance_transfer_dispute_reviewer(
            dispute_ref uuid, reviewer_ref uuid, assignment_ref uuid, at_time timestamptz
        ) RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT EXISTS (
                SELECT 1 FROM uvse_finance_transfer_dispute_provenance(dispute_ref) evidence
                JOIN uvse_admin_assignment grant_row ON grant_row.id = assignment_ref
                JOIN uvse_identity reviewer ON reviewer.id = reviewer_ref
                WHERE grant_row.user_id = reviewer.id AND grant_row.organization_id = evidence.scope_id
                  AND grant_row.scope_kind = evidence.scope_kind
                  AND grant_row.role = evidence.scope_kind || '_admin'
                  AND reviewer.status = 'active'
                  AND reviewer.activated_at <= at_time
                  AND grant_row.state = 'active' AND grant_row.starts_at <= at_time
                  AND (grant_row.expires_at IS NULL OR grant_row.expires_at > at_time)
                  AND NOT uvse_finance_group_same_person(reviewer_ref, evidence.sender_id)
                  AND NOT uvse_finance_group_same_person(reviewer_ref, evidence.recipient_id)
            )
        $$;

        CREATE FUNCTION uvse_finance_transfer_dispute_policy(at_time timestamptz)
        RETURNS TABLE (policy_id uuid, ttl_seconds integer) LANGUAGE sql STABLE AS $$
            SELECT id, approval_ttl_seconds FROM uvse_finance_approval_policy
            WHERE policy_key = 'finance.organization.source_approval' AND state = 'published'
              AND effective_at <= at_time
            ORDER BY version DESC LIMIT 1
        $$;

        CREATE FUNCTION uvse_finance_transfer_dispute_terms(
            provenance_digest text, reviewer_ref uuid, assignment_ref uuid, policy_ref uuid,
            decision text, expiry timestamptz
        ) RETURNS text LANGUAGE sql IMMUTABLE STRICT AS $$
            SELECT uvse_finance_transfer_dispute_digest(ARRAY[
                'uvse_transfer_dispute_offer_v1', provenance_digest, reviewer_ref::text,
                assignment_ref::text, policy_ref::text, decision, extract(epoch FROM expiry)::text
            ])
        $$;

        -- The settlement revision replaces this typed hook and shares the dispute row lock.
        CREATE FUNCTION uvse_finance_transfer_dispute_has_settlement(dispute_ref uuid)
        RETURNS boolean LANGUAGE sql STABLE AS $$ SELECT false $$;
    """)


def _decision_functions() -> None:
    op.execute("""
        CREATE FUNCTION uvse_finance_transfer_dispute_recipient_current(dispute_ref uuid, at_time timestamptz)
        RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT EXISTS (
                SELECT 1 FROM uvse_finance_transfer_dispute_provenance(dispute_ref) evidence
                JOIN uvse_membership member ON member.id = evidence.recipient_membership_id
                JOIN uvse_identity recipient ON recipient.id = evidence.recipient_id
                LEFT JOIN uvse_organization member_group
                  ON member_group.id = member.group_id AND member_group.parent_id = member.cbo_id
                 AND member_group.kind = 'group' AND member_group.state = 'active'
                WHERE member.user_id = recipient.id AND member.cbo_id = evidence.recipient_cbo_id
                  AND member.state = 'active' AND member.starts_at <= at_time
                  AND (member.expires_at IS NULL OR member.expires_at > at_time)
                  AND (member.group_id IS NULL OR member_group.id IS NOT NULL)
                  AND recipient.status = 'active' AND recipient.activated_at <= at_time
            )
        $$;

        CREATE FUNCTION uvse_finance_transfer_dispute_step_up(
            login_ref uuid, actor_ref uuid, audience_ref text, scope_ref uuid, at_time timestamptz
        ) RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT EXISTS (
                SELECT 1 FROM uvse_session login
                JOIN uvse_identity subject ON subject.id = login.user_id
                JOIN uvse_mfa_session_proof proof ON proof.session_id = login.id
                JOIN uvse_mfa_factor factor ON factor.id = proof.factor_id
                LEFT JOIN uvse_refresh_family family ON family.session_id = login.id
                WHERE login.id = login_ref AND login.user_id = actor_ref
                  AND login.audience = audience_ref AND login.purpose = 'business'
                  AND login.revoked_at IS NULL AND login.created_at <= at_time
                  AND login.expires_at > at_time AND subject.status = 'active'
                  AND (family.id IS NULL OR (
                        family.user_id = login.user_id AND family.audience = login.audience
                        AND family.purpose = login.purpose AND family.security_version = login.security_version
                        AND family.version = login.credential_generation AND family.revoked_at IS NULL
                        AND family.created_at <= at_time
                        AND at_time < least(family.idle_expires_at, family.absolute_expires_at)))
                  AND subject.activated_at <= at_time AND login.security_version = subject.security_version
                  AND (scope_ref IS NULL OR (CASE WHEN audience_ref = 'admin'
                        THEN login.assignment_id ELSE login.membership_id END) = scope_ref)
                  AND proof.user_id = actor_ref AND proof.audience = audience_ref
                  AND proof.security_version = subject.security_version AND proof.method = 'totp'
                  AND proof.verified_at <= at_time AND proof.verified_at + interval '300 seconds' > at_time
                  AND factor.user_id = actor_ref AND factor.state = 'verified'
                  AND factor.revision = proof.factor_revision
            )
        $$;

        CREATE FUNCTION uvse_finance_transfer_dispute_authorized(dispute_ref uuid)
        RETURNS TABLE (sender_id uuid, recipient_id uuid, source_wallet_id uuid,
            destination_wallet_id uuid, scope_id uuid, scope_kind text, reviewer_id uuid,
            reviewer_assignment_id uuid, terms_sha256 text, amount_minor bigint,
            authorized_at timestamptz, expires_at timestamptz, review_audit_id uuid,
            consent_audit_id uuid, recipient_membership_id uuid)
        LANGUAGE sql VOLATILE AS $$
            WITH decision_clock AS MATERIALIZED (SELECT clock_timestamp() AS at_time)
            SELECT evidence.sender_id, evidence.recipient_id,
                   evidence.source_wallet_id, evidence.destination_wallet_id,
                   evidence.scope_id, evidence.scope_kind, review.reviewer_id,
                   review.reviewer_assignment_id, review.terms_sha256::text, evidence.amount_minor,
                   consent.authorized_at, consent.expires_at, review.audit_id, consent.audit_id,
                   evidence.recipient_membership_id
            FROM uvse_finance_transfer_dispute_provenance(dispute_ref) evidence
            JOIN uvse_finance_transfer_dispute_review review ON review.dispute_id = dispute_ref
            JOIN uvse_finance_transfer_dispute_consent consent ON consent.dispute_id = dispute_ref
            CROSS JOIN decision_clock
            WHERE review.decision = 'approved' AND review.scope_id = evidence.scope_id
              AND consent.decision = 'authorized' AND consent.terms_sha256 = review.terms_sha256
              AND consent.source_wallet_id = evidence.source_wallet_id
              AND consent.destination_wallet_id = evidence.destination_wallet_id
              AND consent.recipient_id = evidence.recipient_id AND consent.amount_minor = evidence.amount_minor
              AND consent.authorized_at <= decision_clock.at_time
              AND consent.expires_at = review.expires_at AND consent.expires_at > decision_clock.at_time
              AND uvse_finance_transfer_dispute_reviewer(
                    dispute_ref, review.reviewer_id, review.reviewer_assignment_id, decision_clock.at_time)
              AND uvse_finance_transfer_dispute_recipient_current(dispute_ref, decision_clock.at_time)
              AND NOT EXISTS (
                    SELECT 1 FROM uvse_finance_transfer_dispute_revocation rv WHERE rv.dispute_id = dispute_ref)
        $$;

        CREATE FUNCTION uvse_finance_transfer_dispute_audit(
            audit_ref uuid, dispute_ref uuid, actor_ref uuid, scope_ref uuid,
            action_ref text, state_ref text, digest_ref text, amount_ref bigint
        ) RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT EXISTS (
                SELECT 1 FROM uvse_audit_record audit
                WHERE audit.id = audit_ref AND audit.actor_type = 'user' AND audit.actor_id = actor_ref
                  AND audit.scope_id IS NOT DISTINCT FROM scope_ref AND audit.action = action_ref
                  AND audit.resource_type = 'finance_transfer_dispute' AND audit.resource_id = dispute_ref
                  AND audit.outcome = 'success' AND audit.details ->> 'state' = state_ref
                  AND audit.details ->> 'terms_sha256' = 'sha256' || chr(58) || digest_ref
                  AND audit.details ->> 'amount_minor' = amount_ref::text
            )
        $$;
    """)
    op.execute("""
        CREATE FUNCTION uvse_guard_transfer_dispute_review()
        RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE
            evidence record;
            policy record;
            now_at timestamptz;
        BEGIN
            IF TG_OP <> 'INSERT' THEN
                RAISE EXCEPTION 'Transfer dispute review is immutable' USING ERRCODE = '23514';
            END IF;
            PERFORM uvse_finance_transfer_dispute_lock_provenance(NEW.dispute_id);
            SELECT * INTO evidence FROM uvse_finance_transfer_dispute_provenance(NEW.dispute_id);
            PERFORM id FROM uvse_identity WHERE id IN (NEW.reviewer_id, evidence.sender_id, evidence.recipient_id)
                ORDER BY id FOR UPDATE NOWAIT;
            PERFORM id FROM uvse_admin_assignment WHERE id = NEW.reviewer_assignment_id FOR SHARE NOWAIT;
            PERFORM pg_advisory_xact_lock_shared(438170112);
            now_at := clock_timestamp();
            SELECT * INTO policy FROM uvse_finance_transfer_dispute_policy(now_at);
            IF evidence.scope_id IS NULL OR NEW.scope_id <> evidence.scope_id
               OR NOT EXISTS (
                      SELECT 1 FROM uvse_finance_transfer_dispute dispute
                      WHERE dispute.id = NEW.dispute_id AND NEW.reviewed_at BETWEEN dispute.opened_at AND now_at)
               OR policy.policy_id IS DISTINCT FROM NEW.approval_policy_id
               OR NEW.expires_at <> NEW.reviewed_at + make_interval(secs => policy.ttl_seconds)
               OR NEW.expires_at <= now_at
               OR NEW.terms_sha256 IS DISTINCT FROM uvse_finance_transfer_dispute_terms(
                      evidence.provenance_sha256, NEW.reviewer_id, NEW.reviewer_assignment_id,
                      NEW.approval_policy_id, NEW.decision, NEW.expires_at)
               OR NOT uvse_finance_transfer_dispute_reviewer(
                      NEW.dispute_id, NEW.reviewer_id, NEW.reviewer_assignment_id, now_at)
               OR NOT uvse_finance_transfer_dispute_step_up(
                      NEW.actor_session_id, NEW.reviewer_id, 'admin', NEW.reviewer_assignment_id, now_at)
               OR NOT uvse_finance_transfer_dispute_audit(
                      NEW.audit_id, NEW.dispute_id, NEW.reviewer_id, NEW.scope_id,
                      'finance.transfer.dispute_reviewed', NEW.decision, NEW.terms_sha256, evidence.amount_minor)
               OR NOT EXISTS (
                      SELECT 1 FROM uvse_audit_record audit WHERE audit.id = NEW.audit_id
                        AND audit.details ->> 'assignment_id' = NEW.reviewer_assignment_id::text)
            THEN
                RAISE EXCEPTION 'Transfer dispute needs exact independent scoped review' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;

        CREATE FUNCTION uvse_guard_transfer_dispute_consent()
        RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE
            evidence record;
            review_row uvse_finance_transfer_dispute_review%ROWTYPE;
            now_at timestamptz;
        BEGIN
            IF TG_OP <> 'INSERT' THEN
                RAISE EXCEPTION 'Transfer dispute consent is immutable' USING ERRCODE = '23514';
            END IF;
            PERFORM uvse_finance_transfer_dispute_lock_provenance(NEW.dispute_id);
            SELECT * INTO evidence FROM uvse_finance_transfer_dispute_provenance(NEW.dispute_id);
            SELECT * INTO review_row FROM uvse_finance_transfer_dispute_review WHERE dispute_id = NEW.dispute_id;
            PERFORM id FROM uvse_identity
                WHERE id IN (evidence.sender_id, evidence.recipient_id, review_row.reviewer_id)
                ORDER BY id FOR UPDATE NOWAIT;
            PERFORM id FROM uvse_admin_assignment WHERE id = review_row.reviewer_assignment_id FOR SHARE NOWAIT;
            now_at := clock_timestamp();
            IF evidence.recipient_id IS DISTINCT FROM NEW.recipient_id
               OR NEW.source_wallet_id <> evidence.source_wallet_id
               OR NEW.destination_wallet_id <> evidence.destination_wallet_id
               OR NEW.amount_minor <> evidence.amount_minor
               OR NEW.authorized_at > now_at OR NEW.expires_at <= now_at
               OR NOT uvse_finance_transfer_dispute_recipient_current(NEW.dispute_id, now_at)
               OR NOT uvse_finance_transfer_dispute_step_up(
                      NEW.actor_session_id, NEW.recipient_id, 'client', evidence.recipient_membership_id, now_at)
               OR NOT EXISTS (
                      SELECT 1 FROM uvse_finance_transfer_dispute_review review
                      WHERE review.dispute_id = NEW.dispute_id AND review.decision = 'approved'
                        AND review.scope_id = evidence.scope_id AND review.terms_sha256 = NEW.terms_sha256
                        AND review.expires_at = NEW.expires_at AND review.reviewed_at <= NEW.authorized_at
                        AND uvse_finance_transfer_dispute_reviewer(
                            NEW.dispute_id, review.reviewer_id, review.reviewer_assignment_id, now_at))
               OR NOT uvse_finance_transfer_dispute_audit(
                      NEW.audit_id, NEW.dispute_id, NEW.recipient_id, NULL,
                      'finance.transfer.dispute_recipient_decided', NEW.decision, NEW.terms_sha256, NEW.amount_minor)
            THEN
                RAISE EXCEPTION 'Transfer dispute needs exact original recipient assent' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;

        CREATE FUNCTION uvse_guard_transfer_dispute_revocation()
        RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE
            consent uvse_finance_transfer_dispute_consent%ROWTYPE;
            now_at timestamptz;
        BEGIN
            IF TG_OP <> 'INSERT' THEN
                RAISE EXCEPTION 'Transfer dispute revocation is immutable' USING ERRCODE = '23514';
            END IF;
            PERFORM id FROM uvse_finance_transfer_dispute WHERE id = NEW.dispute_id FOR UPDATE NOWAIT;
            PERFORM id FROM uvse_identity WHERE id = NEW.recipient_id FOR UPDATE NOWAIT;
            SELECT * INTO consent FROM uvse_finance_transfer_dispute_consent WHERE dispute_id = NEW.dispute_id;
            now_at := clock_timestamp();
            IF consent.recipient_id IS DISTINCT FROM NEW.recipient_id
               OR consent.decision <> 'authorized' OR consent.terms_sha256 <> NEW.terms_sha256
               OR NEW.revoked_at NOT BETWEEN consent.authorized_at AND now_at
               OR uvse_finance_transfer_dispute_has_settlement(NEW.dispute_id)
               OR NOT uvse_finance_transfer_dispute_step_up(
                      NEW.actor_session_id, NEW.recipient_id, 'client', NULL, now_at)
               OR NOT uvse_finance_transfer_dispute_audit(
                      NEW.audit_id, NEW.dispute_id, NEW.recipient_id, NULL,
                      'finance.transfer.dispute_recipient_revoked', 'revoked', NEW.terms_sha256, consent.amount_minor)
            THEN
                RAISE EXCEPTION 'Transfer dispute withdrawal needs the original unposted recipient assent'
                    USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;

        CREATE FUNCTION uvse_guard_transfer_dispute_scope()
        RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP <> 'INSERT' OR NEW.provenance_sha256 IS DISTINCT FROM (
                SELECT candidate.provenance_sha256
                FROM uvse_finance_transfer_dispute_scope_candidate(NEW.dispute_id) candidate
            ) THEN
                RAISE EXCEPTION 'Transfer dispute original custody scope is immutable' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;
    """)


def _install_guards() -> None:
    for name, table in (
        ("scope", _SCOPE),
        ("review", _REVIEW),
        ("consent", _CONSENT),
        ("revocation", _REVOCATION),
    ):
        function = f"uvse_guard_transfer_dispute_{name}()"
        op.execute(f"""
            CREATE TRIGGER finance_transfer_dispute_{name}_proof BEFORE INSERT OR UPDATE OR DELETE ON {table}
                FOR EACH ROW EXECUTE FUNCTION {function};
            CREATE TRIGGER finance_transfer_dispute_{name}_retention BEFORE TRUNCATE ON {table}
                FOR EACH STATEMENT EXECUTE FUNCTION {function};
        """)


def downgrade() -> None:
    op.execute(f"""
        LOCK TABLE {_DISPUTE}, {_SCOPE}, {_REVIEW}, {_CONSENT}, {_REVOCATION} IN ACCESS EXCLUSIVE MODE;
        DO $$ BEGIN
            IF EXISTS (SELECT 1 FROM {_REVIEW}) OR EXISTS (SELECT 1 FROM {_CONSENT})
               OR EXISTS (SELECT 1 FROM {_REVOCATION}) OR EXISTS (SELECT 1 FROM {_SCOPE})
            THEN
                RAISE EXCEPTION 'Transfer dispute review and original scope evidence require retention';
            END IF;
        END $$;
        DROP TRIGGER finance_transfer_dispute_capture_scope ON {_DISPUTE};
    """)
    for table in (_REVOCATION, _CONSENT, _REVIEW, _SCOPE):
        op.drop_table(table)
    op.execute("""
        DROP FUNCTION uvse_guard_transfer_dispute_scope();
        DROP FUNCTION uvse_guard_transfer_dispute_revocation();
        DROP FUNCTION uvse_guard_transfer_dispute_consent();
        DROP FUNCTION uvse_guard_transfer_dispute_review();
        DROP FUNCTION uvse_finance_transfer_dispute_authorized(uuid);
        DROP FUNCTION uvse_finance_transfer_dispute_audit(uuid, uuid, uuid, uuid, text, text, text, bigint);
        DROP FUNCTION uvse_finance_transfer_dispute_step_up(uuid, uuid, text, uuid, timestamptz);
        DROP FUNCTION uvse_finance_transfer_dispute_recipient_current(uuid, timestamptz);
        DROP FUNCTION uvse_finance_transfer_dispute_has_settlement(uuid);
        DROP FUNCTION uvse_finance_transfer_dispute_terms(text, uuid, uuid, uuid, text, timestamptz);
        DROP FUNCTION uvse_finance_transfer_dispute_policy(timestamptz);
        DROP FUNCTION uvse_finance_transfer_dispute_reviewer(uuid, uuid, uuid, timestamptz);
        DROP FUNCTION uvse_finance_capture_transfer_dispute_scope();
        DROP FUNCTION uvse_finance_transfer_dispute_lock_provenance(uuid);
        DROP FUNCTION uvse_finance_transfer_dispute_provenance(uuid);
        DROP FUNCTION uvse_finance_transfer_dispute_scope_candidate(uuid);
        DROP FUNCTION uvse_finance_transfer_dispute_history(uuid, timestamptz);
        DROP FUNCTION uvse_finance_transfer_dispute_digest(text[]);
    """)
