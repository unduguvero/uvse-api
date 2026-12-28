"""Retain exact non-posting CBO guarantee terms, votes and affected member assent."""

from collections.abc import Sequence
from uuid import UUID

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB

from alembic import op

revision: str = "0144_mgr_cbo_guarantee_terms"
down_revision: str | None = "0143_mgr_savings_reversal"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_COMMITMENT = "uvse_finance_mgr_cbo_guarantee_commitment"
_VOTE = "uvse_finance_mgr_cbo_guarantee_vote"
_ASSENT = "uvse_finance_mgr_cbo_guarantee_assent"


def _ref(
    name: str,
    relation: str,
    *,
    key: str = "id",
    nullable: bool = False,
    primary: bool = False,
    unique: bool = False,
) -> sa.Column[UUID]:
    return sa.Column(
        name,
        sa.Uuid(),
        sa.ForeignKey(f"uvse_{relation}.{key}", ondelete="RESTRICT"),
        nullable=nullable,
        primary_key=primary,
        unique=unique,
    )


def upgrade() -> None:
    op.create_table(
        _COMMITMENT,
        sa.Column("id", sa.Uuid(), primary_key=True),
        _ref("obligation_id", "finance_mgr_recovery_attempt", key="obligation_id"),
        sa.Column("revision", sa.Integer(), nullable=False),
        _ref("member_id", "identity"),
        _ref("membership_id", "membership"),
        sa.Column("membership_version", sa.Integer(), nullable=False),
        _ref("group_id", "organization"),
        _ref("cbo_id", "organization"),
        _ref("source_wallet_id", "finance_wallet"),
        _ref("source_ledger_id", "finance_account"),
        _ref(
            "savings_allocation_id",
            "finance_mgr_savings_recovery_application",
            key="allocation_id",
            nullable=True,
        ),
        sa.Column("outstanding_minor", sa.BigInteger(), nullable=False),
        sa.Column("principal_minor", sa.BigInteger(), nullable=False),
        sa.Column("installments", JSONB(), nullable=False),
        sa.Column("agreement_evidence_id", sa.Uuid(), nullable=False),
        sa.Column("agreement_sha256", sa.String(64), nullable=False),
        sa.Column("terms_sha256", sa.String(64), nullable=False),
        _ref("proposer_id", "identity"),
        sa.Column("proposer_audience", sa.String(8), nullable=False),
        _ref("proposer_assignment_id", "admin_assignment", nullable=True),
        _ref("proposer_session_id", "session"),
        sa.Column("proposed_at", sa.DateTime(timezone=True), nullable=False),
        _ref("audit_id", "audit_record", unique=True),
        sa.UniqueConstraint("obligation_id", "revision", name="uq_mgr_cbo_guarantee_revision"),
        sa.CheckConstraint("revision > 0 AND membership_version > 0", name="revision"),
        sa.CheckConstraint(
            "principal_minor > 0 AND principal_minor <= outstanding_minor", name="amount"
        ),
        sa.CheckConstraint(
            "(proposer_audience = 'admin' AND proposer_assignment_id IS NOT NULL) OR "
            "(proposer_audience = 'client' AND proposer_assignment_id IS NULL AND proposer_id = member_id)",
            name="proposer",
        ),
        sa.CheckConstraint(
            "terms_sha256 ~ '^[0-9a-f]{64}$' AND agreement_sha256 ~ '^[0-9a-f]{64}$'",
            name="digests",
        ),
    )
    op.create_table(
        _VOTE,
        _ref("commitment_id", "finance_mgr_cbo_guarantee_commitment", primary=True),
        sa.Column("office", sa.String(24), primary_key=True),
        _ref("voter_id", "identity"),
        _ref("membership_id", "membership"),
        sa.Column("membership_version", sa.Integer(), nullable=False),
        _ref("appointment_id", "executive_appointment"),
        sa.Column("appointment_version", sa.Integer(), nullable=False),
        _ref("session_id", "session"),
        sa.Column("decision", sa.String(12), nullable=False),
        sa.Column("terms_sha256", sa.String(64), nullable=False),
        sa.Column("voted_at", sa.DateTime(timezone=True), nullable=False),
        _ref("audit_id", "audit_record", unique=True),
        sa.UniqueConstraint("commitment_id", "voter_id", name="uq_mgr_cbo_guarantee_voter"),
        sa.CheckConstraint("office IN ('chairperson','secretary','treasurer')", name="office"),
        sa.CheckConstraint("decision IN ('approved','declined')", name="decision"),
        sa.CheckConstraint("membership_version > 0 AND appointment_version > 0", name="version"),
        sa.CheckConstraint("terms_sha256 ~ '^[0-9a-f]{64}$'", name="digest"),
    )
    op.create_table(
        _ASSENT,
        _ref("commitment_id", "finance_mgr_cbo_guarantee_commitment", primary=True),
        _ref("member_id", "identity"),
        _ref("session_id", "session"),
        sa.Column("decision", sa.String(12), nullable=False),
        sa.Column("terms_sha256", sa.String(64), nullable=False),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=False),
        _ref("audit_id", "audit_record", unique=True),
        sa.CheckConstraint("decision IN ('accepted','declined')", name="decision"),
        sa.CheckConstraint("terms_sha256 ~ '^[0-9a-f]{64}$'", name="digest"),
    )
    _install_case_evidence()
    _install_approval_evidence()
    _install_write_guards()


def _install_case_evidence() -> None:
    op.execute("""
        CREATE FUNCTION uvse_mgr_cbo_guarantee_has_use(commitment_ref uuid)
        RETURNS boolean LANGUAGE sql STABLE AS $$ SELECT false $$;

        CREATE FUNCTION uvse_mgr_cbo_guarantee_digest(payload jsonb)
        RETURNS text LANGUAGE sql IMMUTABLE STRICT AS $$
            SELECT encode(sha256(convert_to(jsonb_build_array(
                'uvse.mgr.cbo-guarantee.terms.v1', 'Africa/Nairobi', 'KES', 0, 0, false, payload
            )::text, 'UTF8')), 'hex')
        $$;

        CREATE FUNCTION uvse_mgr_cbo_guarantee_schedule(
            schedule jsonb, principal bigint, first_after date
        ) RETURNS boolean LANGUAGE plpgsql IMMUTABLE STRICT AS $$
        DECLARE
            installment jsonb;
            due date;
            previous_due date := first_after;
            total numeric := 0;
        BEGIN
            IF jsonb_typeof(schedule) <> 'array' THEN RETURN false; END IF;
            IF jsonb_array_length(schedule) NOT BETWEEN 1 AND 120 THEN RETURN false; END IF;
            FOR installment IN SELECT item.value FROM jsonb_array_elements(schedule) item
            LOOP
                IF jsonb_typeof(installment) <> 'object'
                   OR jsonb_typeof(installment->'amount_minor') IS DISTINCT FROM 'number'
                   OR jsonb_typeof(installment->'due_date') IS DISTINCT FROM 'string'
                   OR installment - ARRAY['due_date','amount_minor'] <> '{}'::jsonb
                   OR installment->>'amount_minor' !~ '^[1-9][0-9]{0,18}$'
                   OR installment->>'due_date' !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}$'
                THEN RETURN false; END IF;
                due := (installment->>'due_date')::date;
                IF due <= previous_due THEN RETURN false; END IF;
                previous_due := due;
                total := total + (installment->>'amount_minor')::numeric;
                IF total > principal THEN RETURN false; END IF;
            END LOOP;
            RETURN total = principal;
        EXCEPTION WHEN invalid_datetime_format OR datetime_field_overflow THEN
            RETURN false;
        END;
        $$;

        CREATE FUNCTION uvse_mgr_cbo_guarantee_candidate(assignment_ref uuid)
        RETURNS TABLE (program_id uuid, cycle_id uuid, participation_id uuid, branch_id uuid, escrow_id uuid,
            member_id uuid, membership_id uuid, membership_version integer, group_id uuid,
            cbo_id uuid, source_wallet_id uuid, source_ledger_id uuid, savings_allocation_id uuid,
            outstanding_minor bigint, available_minor bigint, uncovered_minor bigint)
        LANGUAGE sql VOLATILE AS $$
            SELECT actual.program_id, actual.cycle_id, actual.participation_id, actual.branch_id, actual.escrow_id,
                actual.member_id, actual.membership_id, actual.membership_version, actual.group_id,
                member_group.parent_id, wallet.id, wallet.ledger_account_id, application.allocation_id,
                actual.outstanding_minor, balance.posted_minor - balance.held_minor,
                (actual.outstanding_minor - ordinary.principal)::bigint
            FROM uvse_mgr_recovery_obligation(assignment_ref) actual
            JOIN uvse_finance_mgr_recovery_attempt attempt ON attempt.obligation_id = assignment_ref
            JOIN uvse_finance_mgr_recovery_notice notice ON notice.obligation_id = attempt.obligation_id
            JOIN uvse_finance_mgr_recovery_mandate mandate ON mandate.id = attempt.mandate_id
            JOIN uvse_audit_record wallet_evidence ON wallet_evidence.id = attempt.audit_record_id
            JOIN uvse_organization member_group ON member_group.id = actual.group_id AND member_group.state = 'active'
            JOIN uvse_organization cbo ON cbo.id = member_group.parent_id AND cbo.kind = 'cbo' AND cbo.state = 'active'
               AND cbo.parent_id = actual.branch_id
            JOIN uvse_finance_contribution_cycle cycle ON cycle.id = actual.cycle_id AND cycle.state = 'active'
            JOIN uvse_finance_contribution_program program ON program.id = actual.program_id AND program.state = 'active'
            JOIN uvse_finance_wallet wallet ON wallet.organization_id = cbo.id AND wallet.organization_kind = 'cbo'
               AND wallet.purpose = 'general' AND wallet.state = 'active' AND wallet.currency = 'KES'
               AND wallet.identity_id IS NULL
            JOIN uvse_finance_wallet_balance balance ON balance.wallet_id = wallet.id
            JOIN uvse_finance_account ledger ON ledger.id = wallet.ledger_account_id
               AND ledger.code = concat_ws(chr(58), 'wallet', 'organization', cbo.id::text, 'general')
               AND ledger.state = 'active' AND ledger.currency = 'KES'
               AND ledger.account_type = 'liability' AND ledger.normal_side = 'credit'
            LEFT JOIN uvse_finance_mgr_savings_recovery_application application
               ON application.obligation_id = assignment_ref
            LEFT JOIN uvse_finance_savings_account savings ON savings.owner_identity_id = actual.member_id
               AND savings.owner_type = 'identity' AND savings.purpose = 'personal_savings'
            CROSS JOIN LATERAL (SELECT CASE WHEN savings.id IS NULL THEN 0::numeric
                ELSE uvse_mgr_savings_ordinary_principal(savings.id, actual.member_id) END AS principal) ordinary
            WHERE actual.due_at < clock_timestamp() AND actual.outstanding_minor > 0
              AND attempt.attempted_at < transaction_timestamp() AND attempt.remaining_minor > 0
              AND attempt.member_id = actual.member_id AND attempt.program_id = actual.program_id
              AND attempt.cycle_id = actual.cycle_id AND mandate.obligation_id = assignment_ref
              AND notice.membership_id = actual.membership_id AND notice.group_id = actual.group_id
              AND mandate.member_id = actual.member_id AND mandate.membership_version = actual.membership_version
              AND wallet_evidence.actor_type = 'system' AND wallet_evidence.outcome = 'success'
              AND wallet_evidence.action = 'finance.contribution.mgr.recovery_attempted'
              AND wallet_evidence.resource_type = 'mgr_recovery_attempt' AND wallet_evidence.resource_id = assignment_ref
              AND wallet_evidence.scope_id = actual.group_id
              AND uvse_finance_group_member_current(actual.membership_id, actual.member_id, actual.group_id, clock_timestamp())
              AND NOT EXISTS (SELECT 1 FROM uvse_finance_savings_account other WHERE other.ledger_account_id = ledger.id)
              AND actual.outstanding_minor <= attempt.remaining_minor - coalesce(application.applied_minor, 0)
              AND actual.outstanding_minor > ordinary.principal
              AND (application.allocation_id IS NULL OR (
                   application.posted_at < transaction_timestamp() AND uvse_mgr_savings_payment_proven(application.allocation_id)))
        $$;

        CREATE FUNCTION uvse_mgr_cbo_guarantee_lock_stage(assignment_ref uuid, actor_ref uuid)
        RETURNS void LANGUAGE plpgsql AS $$
        DECLARE scope_row record;
        BEGIN
            SELECT attempt.program_id, attempt.cycle_id, attempt.member_id, notice.membership_id,
                   notice.group_id, member_group.parent_id AS cbo_id, notice.branch_id
              INTO scope_row
            FROM uvse_finance_mgr_recovery_attempt attempt
            JOIN uvse_finance_mgr_recovery_notice notice ON notice.obligation_id = attempt.obligation_id
            JOIN uvse_organization member_group ON member_group.id = notice.group_id
            WHERE attempt.obligation_id = assignment_ref;
            IF NOT FOUND THEN RETURN; END IF;
            PERFORM id FROM uvse_finance_contribution_program WHERE id = scope_row.program_id FOR UPDATE NOWAIT;
            PERFORM id FROM uvse_finance_contribution_cycle WHERE id = scope_row.cycle_id FOR UPDATE NOWAIT;
            PERFORM id FROM uvse_finance_contribution_cycle_participation WHERE id = assignment_ref FOR UPDATE NOWAIT;
            PERFORM id FROM uvse_identity
            WHERE id IN (actor_ref, scope_row.member_id)
              OR id IN (SELECT member_user_id FROM uvse_executive_appointment
                        WHERE organization_id = scope_row.cbo_id AND state = 'active')
              OR id = (SELECT proposer_id FROM uvse_finance_mgr_cbo_guarantee_commitment
                       WHERE obligation_id = assignment_ref ORDER BY revision DESC LIMIT 1)
            ORDER BY id FOR UPDATE NOWAIT;
            PERFORM id FROM uvse_membership
            WHERE id = scope_row.membership_id OR id IN (
                SELECT membership_id FROM uvse_executive_appointment
                WHERE organization_id = scope_row.cbo_id AND state = 'active')
            ORDER BY id FOR SHARE NOWAIT;
            PERFORM id FROM uvse_executive_appointment
            WHERE organization_id = scope_row.cbo_id AND state = 'active' ORDER BY id FOR SHARE NOWAIT;
            PERFORM id FROM uvse_organization
            WHERE id IN (scope_row.group_id, scope_row.cbo_id, scope_row.branch_id)
              OR id = (SELECT parent_id FROM uvse_organization WHERE id = scope_row.branch_id)
              OR id IN (SELECT member.group_id FROM uvse_membership member
                        JOIN uvse_executive_appointment incumbent ON incumbent.membership_id = member.id
                        WHERE incumbent.organization_id = scope_row.cbo_id AND incumbent.state = 'active')
            ORDER BY id FOR SHARE NOWAIT;
            PERFORM id FROM uvse_admin_assignment WHERE user_id = actor_ref AND organization_id = scope_row.cbo_id
                ORDER BY id FOR SHARE NOWAIT;
            PERFORM id FROM uvse_finance_savings_account WHERE owner_identity_id = scope_row.member_id
                AND purpose = 'personal_savings' ORDER BY id FOR SHARE NOWAIT;
            PERFORM id FROM uvse_finance_account
            WHERE id IN (SELECT ledger_account_id FROM uvse_finance_wallet WHERE organization_id = scope_row.cbo_id
                         UNION ALL SELECT ledger_account_id FROM uvse_finance_savings_account
                             WHERE owner_identity_id = scope_row.member_id AND purpose = 'personal_savings')
            ORDER BY id FOR SHARE NOWAIT;
            PERFORM id FROM uvse_finance_wallet WHERE organization_id = scope_row.cbo_id
                ORDER BY id FOR SHARE NOWAIT;
            PERFORM wallet_id FROM uvse_finance_wallet_balance WHERE wallet_id IN (
                SELECT id FROM uvse_finance_wallet WHERE organization_id = scope_row.cbo_id)
            ORDER BY wallet_id FOR SHARE NOWAIT;
        END;
        $$;
    """)


def _install_approval_evidence() -> None:
    op.execute("""
        CREATE FUNCTION uvse_mgr_cbo_guarantee_admin(
            cbo_ref uuid, actor_ref uuid, assignment_ref uuid, at_time timestamptz
        ) RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT EXISTS (
                SELECT 1 FROM uvse_admin_assignment grant_row
                JOIN uvse_identity actor ON actor.id = grant_row.user_id
                JOIN uvse_organization cbo ON cbo.id = grant_row.organization_id
                JOIN uvse_organization branch ON branch.id = cbo.parent_id
                JOIN uvse_organization foundation ON foundation.id = branch.parent_id
                WHERE grant_row.id = assignment_ref AND grant_row.user_id = actor_ref
                  AND grant_row.organization_id = cbo_ref AND grant_row.scope_kind = 'cbo'
                  AND grant_row.role = 'cbo_admin' AND grant_row.state = 'active'
                  AND grant_row.starts_at <= at_time AND (grant_row.expires_at IS NULL OR grant_row.expires_at > at_time)
                  AND actor.status = 'active' AND actor.activated_at <= at_time
                  AND cbo.kind = 'cbo' AND cbo.state = 'active'
                  AND branch.kind = 'branch' AND branch.state = 'active'
                  AND foundation.kind = 'foundation' AND foundation.state = 'active'
            )
        $$;

        CREATE FUNCTION uvse_mgr_cbo_guarantee_step_up(
            login_ref uuid, actor_ref uuid, audience_ref text, binding_ref uuid, at_time timestamptz
        ) RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT EXISTS (
                SELECT 1 FROM uvse_session login
                JOIN uvse_identity actor ON actor.id = login.user_id
                JOIN uvse_mfa_session_proof proof ON proof.session_id = login.id
                JOIN uvse_mfa_factor factor ON factor.id = proof.factor_id
                LEFT JOIN uvse_refresh_family refresh ON refresh.session_id = login.id
                WHERE login.id = login_ref AND login.user_id = actor_ref AND login.audience = audience_ref
                  AND login.purpose = 'business' AND login.revoked_at IS NULL
                  AND login.created_at <= at_time AND login.expires_at > at_time
                  AND login.security_version = actor.security_version
                  AND CASE WHEN audience_ref = 'admin' THEN login.assignment_id ELSE login.membership_id END = binding_ref
                  AND actor.status = 'active' AND actor.activated_at <= at_time
                  AND (refresh.id IS NULL OR (refresh.revoked_at IS NULL AND refresh.created_at <= at_time
                      AND at_time < least(refresh.idle_expires_at, refresh.absolute_expires_at)
                      AND refresh.version = login.credential_generation))
                  AND proof.user_id = actor_ref AND proof.audience = audience_ref AND proof.method = 'totp'
                  AND proof.security_version = actor.security_version AND proof.verified_at <= at_time
                  AND proof.verified_at + interval '300 seconds' > at_time
                  AND factor.user_id = actor_ref AND factor.state = 'verified' AND factor.revision = proof.factor_revision
            )
        $$;

        CREATE FUNCTION uvse_mgr_cbo_guarantee_seats(cbo_ref uuid, at_time timestamptz)
        RETURNS TABLE (appointment_id uuid, appointment_version integer, office text,
            voter_id uuid, membership_id uuid, membership_version integer)
        LANGUAGE sql STABLE AS $$
            SELECT seat.id, seat.version, seat.office::text, seat.member_user_id, member.id, member.version
            FROM uvse_executive_appointment seat
            JOIN uvse_membership member ON member.id = seat.membership_id AND member.user_id = seat.member_user_id
            JOIN uvse_identity actor ON actor.id = member.user_id
            JOIN uvse_organization cbo ON cbo.id = seat.organization_id
            JOIN uvse_organization branch ON branch.id = cbo.parent_id
            JOIN uvse_organization foundation ON foundation.id = branch.parent_id
            LEFT JOIN uvse_organization child_group ON child_group.id = member.group_id
                AND child_group.kind = 'group' AND child_group.parent_id = cbo.id AND child_group.state = 'active'
            WHERE seat.organization_id = cbo_ref AND seat.organization_kind = 'cbo' AND seat.state = 'active'
              AND seat.appointed_at <= at_time AND member.state = 'active' AND member.cbo_id = cbo_ref
              AND member.starts_at <= at_time AND (member.expires_at IS NULL OR member.expires_at > at_time)
              AND (member.group_id IS NULL OR child_group.id IS NOT NULL)
              AND actor.status = 'active' AND actor.activated_at <= at_time
              AND cbo.kind = 'cbo' AND cbo.state = 'active'
              AND branch.kind = 'branch' AND branch.state = 'active'
              AND foundation.kind = 'foundation' AND foundation.state = 'active'
        $$;

        CREATE FUNCTION uvse_mgr_cbo_guarantee_member(
            agreement uvse_finance_mgr_cbo_guarantee_commitment, at_time timestamptz
        ) RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT EXISTS (
                SELECT 1 FROM uvse_membership member
                JOIN uvse_identity actor ON actor.id = member.user_id
                JOIN uvse_organization member_group ON member_group.id = member.group_id
                WHERE member.id = agreement.membership_id AND member.user_id = agreement.member_id
                  AND member.version = agreement.membership_version AND member.cbo_id = agreement.cbo_id
                  AND member.group_id = agreement.group_id AND member_group.parent_id = agreement.cbo_id
                  AND actor.status = 'active' AND actor.activated_at <= at_time
                  AND uvse_finance_group_member_current(member.id, actor.id, agreement.group_id, at_time)
            )
        $$;

        CREATE FUNCTION uvse_mgr_cbo_guarantee_quorum(
            agreement uvse_finance_mgr_cbo_guarantee_commitment, at_time timestamptz
        ) RETURNS boolean LANGUAGE sql STABLE AS $$
            WITH confirmed AS MATERIALIZED (
                SELECT vote.office, vote.voter_id
                FROM uvse_finance_mgr_cbo_guarantee_vote vote
                JOIN uvse_mgr_cbo_guarantee_seats(agreement.cbo_id, at_time) seat
                  ON seat.office = vote.office AND seat.appointment_id = vote.appointment_id
                 AND seat.appointment_version = vote.appointment_version AND seat.voter_id = vote.voter_id
                 AND seat.membership_id = vote.membership_id AND seat.membership_version = vote.membership_version
                WHERE vote.commitment_id = agreement.id AND vote.decision = 'approved'
                  AND vote.terms_sha256 = agreement.terms_sha256
                  AND NOT uvse_finance_group_same_person(vote.voter_id, agreement.member_id)
                  AND NOT uvse_finance_group_same_person(vote.voter_id, agreement.proposer_id)
            )
            SELECT (SELECT count(*) FROM confirmed) = 3 AND NOT EXISTS (
                SELECT 1 FROM confirmed first JOIN confirmed second ON first.office < second.office
                WHERE uvse_finance_group_same_person(first.voter_id, second.voter_id)
            )
        $$;

        CREATE FUNCTION uvse_mgr_cbo_guarantee_latest(agreement uvse_finance_mgr_cbo_guarantee_commitment)
        RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT NOT EXISTS (
                SELECT 1 FROM uvse_finance_mgr_cbo_guarantee_commitment newer
                WHERE newer.obligation_id = agreement.obligation_id AND newer.revision > agreement.revision
            )
        $$;

        CREATE FUNCTION uvse_mgr_cbo_guarantee_current(agreement uvse_finance_mgr_cbo_guarantee_commitment)
        RETURNS boolean LANGUAGE sql VOLATILE AS $$
            SELECT uvse_mgr_cbo_guarantee_latest(agreement)
              AND NOT uvse_mgr_cbo_guarantee_has_use(agreement.id)
              AND uvse_mgr_cbo_guarantee_schedule(
                  agreement.installments, agreement.principal_minor,
                  (clock_timestamp() AT TIME ZONE 'Africa/Nairobi')::date)
              AND EXISTS (
                  SELECT 1 FROM uvse_mgr_cbo_guarantee_candidate(agreement.obligation_id) actual
                  WHERE (actual.member_id, actual.membership_id, actual.membership_version, actual.group_id,
                         actual.cbo_id, actual.source_wallet_id, actual.source_ledger_id, actual.outstanding_minor)
                      = (agreement.member_id, agreement.membership_id, agreement.membership_version, agreement.group_id,
                         agreement.cbo_id, agreement.source_wallet_id, agreement.source_ledger_id, agreement.outstanding_minor)
                    AND actual.savings_allocation_id IS NOT DISTINCT FROM agreement.savings_allocation_id
                    AND least(actual.available_minor, actual.uncovered_minor) >= agreement.principal_minor
              )
        $$;

        CREATE FUNCTION uvse_mgr_cbo_guarantee_authorized(commitment_ref uuid)
        RETURNS TABLE (commitment_id uuid, obligation_id uuid, program_id uuid, cycle_id uuid,
            participation_id uuid, branch_id uuid, escrow_id uuid, member_id uuid, membership_id uuid,
            membership_version integer, group_id uuid, cbo_id uuid, source_wallet_id uuid, source_ledger_id uuid,
            outstanding_minor bigint, principal_minor bigint, terms_sha256 text, proposer_id uuid,
            chairperson_id uuid, secretary_id uuid, treasurer_id uuid, assent_audit_id uuid, installments jsonb)
        LANGUAGE sql VOLATILE AS $$
            WITH sampled AS MATERIALIZED (SELECT clock_timestamp() AS at_time)
            SELECT agreement.id, agreement.obligation_id, attempt.program_id, attempt.cycle_id,
                notice.participation_id, notice.branch_id, notice.escrow_id, agreement.member_id,
                agreement.membership_id, agreement.membership_version, agreement.group_id, agreement.cbo_id,
                agreement.source_wallet_id, agreement.source_ledger_id, agreement.outstanding_minor,
                agreement.principal_minor, agreement.terms_sha256::text, agreement.proposer_id,
                chair.voter_id, secretary.voter_id, treasurer.voter_id, assent.audit_id, agreement.installments
            FROM uvse_finance_mgr_cbo_guarantee_commitment agreement
            JOIN uvse_finance_mgr_recovery_attempt attempt ON attempt.obligation_id = agreement.obligation_id
            JOIN uvse_finance_mgr_recovery_notice notice ON notice.obligation_id = agreement.obligation_id
            JOIN uvse_finance_mgr_cbo_guarantee_assent assent ON assent.commitment_id = agreement.id
            JOIN uvse_finance_mgr_cbo_guarantee_vote chair ON chair.commitment_id = agreement.id AND chair.office = 'chairperson'
            JOIN uvse_finance_mgr_cbo_guarantee_vote secretary ON secretary.commitment_id = agreement.id AND secretary.office = 'secretary'
            JOIN uvse_finance_mgr_cbo_guarantee_vote treasurer ON treasurer.commitment_id = agreement.id AND treasurer.office = 'treasurer'
            CROSS JOIN sampled
            WHERE agreement.id = commitment_ref AND assent.decision = 'accepted'
              AND assent.member_id = agreement.member_id AND assent.terms_sha256 = agreement.terms_sha256
              AND uvse_mgr_cbo_guarantee_latest(agreement)
              AND uvse_mgr_cbo_guarantee_schedule(agreement.installments, agreement.principal_minor,
                   (sampled.at_time AT TIME ZONE 'Africa/Nairobi')::date)
              AND uvse_mgr_cbo_guarantee_member(agreement, sampled.at_time)
              AND uvse_mgr_cbo_guarantee_quorum(agreement, sampled.at_time)
        $$;

        CREATE FUNCTION uvse_mgr_cbo_guarantee_ready(commitment_ref uuid)
        RETURNS TABLE (commitment_id uuid, obligation_id uuid, program_id uuid, cycle_id uuid,
            participation_id uuid, branch_id uuid, escrow_id uuid, member_id uuid, membership_id uuid,
            membership_version integer, group_id uuid, cbo_id uuid, source_wallet_id uuid, source_ledger_id uuid,
            outstanding_minor bigint, principal_minor bigint, terms_sha256 text, proposer_id uuid,
            chairperson_id uuid, secretary_id uuid, treasurer_id uuid, assent_audit_id uuid, installments jsonb)
        LANGUAGE sql VOLATILE AS $$
            SELECT approved.*
            FROM uvse_mgr_cbo_guarantee_authorized(commitment_ref) approved
            JOIN uvse_finance_mgr_cbo_guarantee_commitment agreement ON agreement.id = approved.commitment_id
            WHERE uvse_mgr_cbo_guarantee_current(agreement)
        $$;
    """)


def _install_write_guards() -> None:
    op.execute("""
        CREATE FUNCTION uvse_mgr_cbo_guarantee_audit(
            audit_ref uuid, agreement_ref uuid, actor_ref uuid, cbo_ref uuid,
            action_ref text, state_ref text, terms_ref text, principal_ref bigint
        ) RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT EXISTS (
                SELECT 1 FROM uvse_audit_record audit WHERE audit.id = audit_ref
                  AND audit.actor_type = 'user' AND audit.actor_id = actor_ref AND audit.outcome = 'success'
                  AND audit.scope_id = cbo_ref AND audit.action = action_ref
                  AND audit.resource_type = 'mgr_cbo_guarantee_commitment' AND audit.resource_id = agreement_ref
                  AND audit.details->>'state' = state_ref
                  AND audit.details->>'terms_sha256' = 'sha256' || chr(58) || terms_ref
                  AND audit.details->'amount_minor' = to_jsonb(principal_ref)
            )
        $$;

        CREATE FUNCTION uvse_guard_mgr_cbo_guarantee_commitment()
        RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE
            current_revision integer;
            checked_at timestamptz;
        BEGIN
            PERFORM uvse_mgr_cbo_guarantee_lock_stage(NEW.obligation_id, NEW.proposer_id);
            SELECT coalesce(max(revision), 0) INTO current_revision
            FROM uvse_finance_mgr_cbo_guarantee_commitment WHERE obligation_id = NEW.obligation_id;
            checked_at := clock_timestamp();
            IF NEW.revision <> current_revision + 1
               OR EXISTS (
                    SELECT 1 FROM uvse_finance_mgr_cbo_guarantee_commitment prior
                    WHERE prior.obligation_id = NEW.obligation_id AND uvse_mgr_cbo_guarantee_has_use(prior.id))
               OR NEW.proposed_at NOT BETWEEN transaction_timestamp() AND checked_at
               OR NEW.terms_sha256 IS DISTINCT FROM uvse_mgr_cbo_guarantee_digest(
                    to_jsonb(NEW) - ARRAY['terms_sha256','proposed_at','audit_id','proposer_session_id'])
               OR NOT uvse_mgr_cbo_guarantee_current(NEW)
               OR NOT uvse_mgr_cbo_guarantee_step_up(
                    NEW.proposer_session_id, NEW.proposer_id, NEW.proposer_audience,
                    coalesce(NEW.proposer_assignment_id, NEW.membership_id), checked_at)
               OR NOT (CASE NEW.proposer_audience
                    WHEN 'client' THEN (NEW.proposer_id = NEW.member_id AND NEW.proposer_assignment_id IS NULL
                         AND uvse_mgr_cbo_guarantee_member(NEW, checked_at))
                    WHEN 'admin' THEN (NOT uvse_finance_group_same_person(NEW.proposer_id, NEW.member_id)
                         AND uvse_mgr_cbo_guarantee_admin(NEW.cbo_id, NEW.proposer_id, NEW.proposer_assignment_id, checked_at))
                    ELSE false END)
               OR NOT uvse_mgr_cbo_guarantee_audit(
                    NEW.audit_id, NEW.id, NEW.proposer_id, NEW.cbo_id, 'finance.contribution.mgr.cbo_guarantee_proposed',
                    'proposed', NEW.terms_sha256, NEW.principal_minor)
            THEN
                RAISE EXCEPTION 'Invalid exact MGR CBO guarantee commitment' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;

        CREATE FUNCTION uvse_guard_mgr_cbo_guarantee_vote()
        RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE
            agreement uvse_finance_mgr_cbo_guarantee_commitment%ROWTYPE;
            checked_at timestamptz;
        BEGIN
            SELECT * INTO STRICT agreement FROM uvse_finance_mgr_cbo_guarantee_commitment WHERE id = NEW.commitment_id;
            PERFORM uvse_mgr_cbo_guarantee_lock_stage(agreement.obligation_id, NEW.voter_id);
            checked_at := clock_timestamp();
            IF NEW.terms_sha256 <> agreement.terms_sha256
               OR NEW.voted_at NOT BETWEEN greatest(agreement.proposed_at, transaction_timestamp()) AND checked_at
               OR NOT uvse_mgr_cbo_guarantee_current(agreement)
               OR NOT uvse_mgr_cbo_guarantee_step_up(NEW.session_id, NEW.voter_id, 'client', NEW.membership_id, checked_at)
               OR NOT EXISTS (
                    SELECT 1 FROM uvse_mgr_cbo_guarantee_seats(agreement.cbo_id, checked_at) seat
                    WHERE (seat.appointment_id, seat.appointment_version, seat.office, seat.voter_id,
                           seat.membership_id, seat.membership_version)
                        = (NEW.appointment_id, NEW.appointment_version, NEW.office, NEW.voter_id,
                           NEW.membership_id, NEW.membership_version))
               OR uvse_finance_group_same_person(NEW.voter_id, agreement.member_id)
               OR uvse_finance_group_same_person(NEW.voter_id, agreement.proposer_id)
               OR EXISTS (
                    SELECT 1 FROM uvse_finance_mgr_cbo_guarantee_vote prior
                    WHERE prior.commitment_id = agreement.id AND (
                        prior.decision = 'declined' OR uvse_finance_group_same_person(NEW.voter_id, prior.voter_id)))
               OR NOT uvse_mgr_cbo_guarantee_audit(
                    NEW.audit_id, agreement.id, NEW.voter_id, agreement.cbo_id, 'finance.contribution.mgr.cbo_guarantee_voted',
                    NEW.decision, NEW.terms_sha256, agreement.principal_minor)
            THEN
                RAISE EXCEPTION 'MGR CBO guarantee vote requires the exact independent incumbent office'
                    USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;

        CREATE FUNCTION uvse_guard_mgr_cbo_guarantee_assent()
        RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE
            agreement uvse_finance_mgr_cbo_guarantee_commitment%ROWTYPE;
            checked_at timestamptz;
        BEGIN
            SELECT * INTO STRICT agreement FROM uvse_finance_mgr_cbo_guarantee_commitment WHERE id = NEW.commitment_id;
            PERFORM uvse_mgr_cbo_guarantee_lock_stage(agreement.obligation_id, NEW.member_id);
            checked_at := clock_timestamp();
            IF NEW.member_id <> agreement.member_id OR NEW.terms_sha256 <> agreement.terms_sha256
               OR NEW.decided_at NOT BETWEEN transaction_timestamp() AND checked_at
               OR NEW.decided_at < (
                    SELECT max(voted_at) FROM uvse_finance_mgr_cbo_guarantee_vote WHERE commitment_id = agreement.id)
               OR NOT uvse_mgr_cbo_guarantee_current(agreement)
               OR NOT uvse_mgr_cbo_guarantee_member(agreement, checked_at)
               OR NOT uvse_mgr_cbo_guarantee_quorum(agreement, checked_at)
               OR NOT uvse_mgr_cbo_guarantee_step_up(
                    NEW.session_id, NEW.member_id, 'client', agreement.membership_id, checked_at)
               OR NOT uvse_mgr_cbo_guarantee_audit(
                    NEW.audit_id, agreement.id, NEW.member_id, agreement.cbo_id, 'finance.contribution.mgr.cbo_guarantee_assent',
                    NEW.decision, NEW.terms_sha256, agreement.principal_minor)
            THEN
                RAISE EXCEPTION 'MGR CBO guarantee assent requires the original member and exact approved terms'
                    USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;

        CREATE FUNCTION uvse_guard_mgr_cbo_guarantee_retention()
        RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            RAISE EXCEPTION 'MGR CBO guarantee evidence is immutable' USING ERRCODE = '23514';
        END;
        $$;
    """)
    for name, relation in (("commitment", _COMMITMENT), ("vote", _VOTE), ("assent", _ASSENT)):
        op.execute(f"""
            CREATE TRIGGER mgr_cbo_guarantee_{name}_proof
                BEFORE INSERT ON {relation} FOR EACH ROW EXECUTE FUNCTION uvse_guard_mgr_cbo_guarantee_{name}();
            CREATE TRIGGER mgr_cbo_guarantee_{name}_immutable
                BEFORE UPDATE OR DELETE ON {relation} FOR EACH ROW EXECUTE FUNCTION uvse_guard_mgr_cbo_guarantee_retention();
            CREATE TRIGGER mgr_cbo_guarantee_{name}_retain
                BEFORE TRUNCATE ON {relation} FOR EACH STATEMENT EXECUTE FUNCTION uvse_guard_mgr_cbo_guarantee_retention();
        """)


def downgrade() -> None:
    op.execute(f"""
        LOCK TABLE {_COMMITMENT}, {_VOTE}, {_ASSENT} IN ACCESS EXCLUSIVE MODE;
        DO $$ BEGIN
            IF EXISTS (SELECT 1 FROM {_COMMITMENT}) THEN
                RAISE EXCEPTION 'MGR CBO guarantee commitments require evidence retention';
            END IF;
        END $$;
    """)
    for name, relation in (("commitment", _COMMITMENT), ("vote", _VOTE), ("assent", _ASSENT)):
        for kind in ("proof", "immutable", "retain"):
            op.execute(f"DROP TRIGGER mgr_cbo_guarantee_{name}_{kind} ON {relation}")
        op.execute(f"DROP FUNCTION uvse_guard_mgr_cbo_guarantee_{name}()")
    op.execute(f"""
        DROP FUNCTION uvse_guard_mgr_cbo_guarantee_retention();
        DROP FUNCTION uvse_mgr_cbo_guarantee_audit(uuid, uuid, uuid, uuid, text, text, text, bigint);
        DROP FUNCTION uvse_mgr_cbo_guarantee_ready(uuid);
        DROP FUNCTION uvse_mgr_cbo_guarantee_authorized(uuid);
        DROP FUNCTION uvse_mgr_cbo_guarantee_current({_COMMITMENT});
        DROP FUNCTION uvse_mgr_cbo_guarantee_latest({_COMMITMENT});
        DROP FUNCTION uvse_mgr_cbo_guarantee_quorum({_COMMITMENT}, timestamptz);
        DROP FUNCTION uvse_mgr_cbo_guarantee_member({_COMMITMENT}, timestamptz);
        DROP FUNCTION uvse_mgr_cbo_guarantee_seats(uuid, timestamptz);
        DROP FUNCTION uvse_mgr_cbo_guarantee_step_up(uuid, uuid, text, uuid, timestamptz);
        DROP FUNCTION uvse_mgr_cbo_guarantee_admin(uuid, uuid, uuid, timestamptz);
        DROP FUNCTION uvse_mgr_cbo_guarantee_lock_stage(uuid, uuid);
        DROP FUNCTION uvse_mgr_cbo_guarantee_candidate(uuid);
        DROP FUNCTION uvse_mgr_cbo_guarantee_schedule(jsonb, bigint, date);
        DROP FUNCTION uvse_mgr_cbo_guarantee_digest(jsonb);
        DROP FUNCTION uvse_mgr_cbo_guarantee_has_use(uuid);
    """)
    for relation in (_ASSENT, _VOTE, _COMMITMENT):
        op.drop_table(relation)
