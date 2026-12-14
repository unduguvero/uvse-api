"""Keep three-seat Group governance and exact assessed penalty waivers."""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0108_mgr_group_governance"
down_revision: str | None = "0107_mgr_voluntary_exit"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_CASE = "uvse_finance_group_governance_case"
_VOTE = "uvse_finance_group_governance_vote"
_WAIVER = "uvse_finance_group_penalty_waiver"
_RESOLUTION = "uvse_finance_group_penalty_resolution"
_ASSESSMENT = "uvse_finance_group_penalty_assessment"
_PAYMENT = "uvse_finance_group_penalty_payment"


def _ref(column: str, table: str, target: str = "id") -> sa.ForeignKeyConstraint:
    return sa.ForeignKeyConstraint([column], [f"{table}.{target}"], ondelete="RESTRICT")


def _check(table: str, name: str, definition: str) -> sa.CheckConstraint:
    return sa.CheckConstraint(definition, name=op.f(f"ck_{table}_{name}"))


def upgrade() -> None:
    op.create_table(
        _CASE,
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("kind", sa.String(24), nullable=False),
        sa.Column("group_id", sa.Uuid(), nullable=False),
        sa.Column("subject_id", sa.Uuid(), nullable=False),
        sa.Column("beneficiary_id", sa.Uuid(), nullable=False),
        sa.Column("proposer_id", sa.Uuid(), nullable=False),
        sa.Column("proposer_membership_id", sa.Uuid(), nullable=False),
        sa.Column("proposer_appointment_id", sa.Uuid(), nullable=False),
        sa.Column("reason", sa.String(300), nullable=False),
        sa.Column("amount_minor", sa.BigInteger(), nullable=False),
        sa.Column("terms_digest", sa.String(64), nullable=False),
        sa.Column("audit_record_id", sa.Uuid(), nullable=False),
        sa.Column("proposed_at", sa.DateTime(timezone=True), nullable=False),
        _ref("group_id", "uvse_organization"),
        _ref("beneficiary_id", "uvse_identity"),
        _ref("proposer_appointment_id", "uvse_executive_appointment"),
        _ref("audit_record_id", "uvse_audit_record"),
        sa.ForeignKeyConstraint(
            ["proposer_membership_id", "proposer_id"],
            ["uvse_membership.id", "uvse_membership.user_id"],
            ondelete="RESTRICT",
            name="fk_group_governance_proposer_membership",
        ),
        _check(_CASE, "kind", "kind = 'penalty_waiver'"),
        _check(_CASE, "amount", "amount_minor > 0"),
        _check(_CASE, "reason", "length(btrim(reason)) BETWEEN 1 AND 300"),
        _check(_CASE, "terms_digest", "terms_digest ~ '^[a-f0-9]{64}$'"),
        sa.UniqueConstraint("audit_record_id", name="uq_group_governance_case_audit"),
    )
    op.create_table(
        _VOTE,
        sa.Column("case_id", sa.Uuid(), primary_key=True),
        sa.Column("office", sa.String(24), primary_key=True),
        sa.Column("office_appointment_id", sa.Uuid(), nullable=False),
        sa.Column("voter_id", sa.Uuid(), nullable=False),
        sa.Column("voter_membership_id", sa.Uuid(), nullable=False),
        sa.Column("voter_person_key", sa.Uuid(), nullable=False),
        sa.Column("audit_record_id", sa.Uuid(), nullable=False),
        sa.Column("approved_at", sa.DateTime(timezone=True), nullable=False),
        _ref("case_id", _CASE),
        _ref("office_appointment_id", "uvse_executive_appointment"),
        _ref("audit_record_id", "uvse_audit_record"),
        sa.ForeignKeyConstraint(
            ["voter_membership_id", "voter_id"],
            ["uvse_membership.id", "uvse_membership.user_id"],
            ondelete="RESTRICT",
            name="fk_group_governance_voter_membership",
        ),
        _check(_VOTE, "office", "office IN ('chairperson','secretary','treasurer')"),
        sa.UniqueConstraint("case_id", "voter_id", name="uq_group_governance_case_voter"),
        sa.UniqueConstraint("case_id", "voter_person_key", name="uq_group_governance_case_person"),
        sa.UniqueConstraint("audit_record_id", name="uq_group_governance_vote_audit"),
    )
    op.create_table(
        _WAIVER,
        sa.Column("assessment_id", sa.Uuid(), primary_key=True),
        sa.Column("case_id", sa.Uuid(), nullable=False),
        sa.Column("audit_record_id", sa.Uuid(), nullable=False),
        sa.Column("waived_at", sa.DateTime(timezone=True), nullable=False),
        _ref("assessment_id", _ASSESSMENT, "cycle_participation_id"),
        _ref("case_id", _CASE),
        _ref("audit_record_id", "uvse_audit_record"),
        sa.UniqueConstraint("case_id", name="uq_group_penalty_waiver_case"),
        sa.UniqueConstraint("audit_record_id", name="uq_group_penalty_waiver_audit"),
    )
    op.create_table(
        _RESOLUTION,
        sa.Column("assessment_id", sa.Uuid(), primary_key=True),
        sa.Column("kind", sa.String(8), nullable=False),
        _ref("assessment_id", _ASSESSMENT, "cycle_participation_id"),
        _check(_RESOLUTION, "kind", "kind IN ('paid','waived')"),
    )
    op.execute(f"LOCK TABLE {_PAYMENT} IN SHARE ROW EXCLUSIVE MODE")
    op.execute(
        f"INSERT INTO {_RESOLUTION} (assessment_id, kind) SELECT assessment_id, 'paid' FROM {_PAYMENT}"
    )
    for table in (_CASE, _VOTE, _WAIVER, _RESOLUTION):
        op.execute(
            f"CREATE TRIGGER trg_group_governance_immutable BEFORE UPDATE OR DELETE ON {table} "
            "FOR EACH ROW EXECUTE FUNCTION uvse_group_penalty_payment_history()"
        )
        op.execute(
            f"CREATE TRIGGER trg_group_governance_no_truncate BEFORE TRUNCATE ON {table} "
            "FOR EACH STATEMENT EXECUTE FUNCTION uvse_group_penalty_payment_history()"
        )
    _install_proof_guards()


def _install_proof_guards() -> None:
    op.execute(
        """
        CREATE FUNCTION uvse_finance_group_person_key(subject_id uuid) RETURNS uuid
        LANGUAGE sql STABLE AS $$
            SELECT COALESCE(
                (SELECT person_id FROM uvse_identity_person_binding WHERE identity_id = subject_id),
                subject_id
            )
        $$
        """
    )
    op.execute(
        """
        CREATE FUNCTION uvse_finance_group_same_person(first_id uuid, second_id uuid)
        RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT uvse_finance_group_person_key(first_id) = uvse_finance_group_person_key(second_id)
                OR EXISTS (
                    SELECT 1 FROM uvse_identity_person_event first
                    JOIN uvse_identity_person_event second ON second.person_id = first.person_id
                    WHERE first.identity_id = first_id AND second.identity_id = second_id
                        AND first.event_type = 'linked' AND second.event_type = 'linked'
                )
        $$
        """
    )
    op.execute(
        f"""
        CREATE FUNCTION uvse_finance_check_group_governance_case() RETURNS trigger AS $$
        BEGIN
            IF NOT EXISTS (
                SELECT 1 FROM {_ASSESSMENT} a
                    JOIN uvse_audit_record audit ON audit.id = NEW.audit_record_id
                    JOIN uvse_executive_appointment office ON office.id = NEW.proposer_appointment_id
                    JOIN uvse_membership member ON member.id = NEW.proposer_membership_id
                WHERE a.cycle_participation_id = NEW.subject_id
                    AND a.group_id = NEW.group_id AND a.member_id = NEW.beneficiary_id
                    AND a.amount_minor = NEW.amount_minor AND a.assessed_at <= NEW.proposed_at
                    AND audit.actor_type = 'user' AND audit.actor_id = NEW.proposer_id
                    AND audit.resource_type = 'finance_group_governance_case'
                    AND audit.resource_id = NEW.id AND audit.scope_id = NEW.group_id
                    AND audit.action = 'finance.contribution.mgr.penalty_waiver_proposed'
                    AND audit.outcome = 'success'
                    AND audit.details ->> 'terms_sha256' = 'sha256:' || NEW.terms_digest
                    AND office.organization_id = NEW.group_id AND office.organization_kind = 'group'
                    AND office.member_user_id = NEW.proposer_id AND office.membership_id = member.id
                    AND office.state = 'active' AND office.appointed_at <= NEW.proposed_at
                    AND member.group_id = NEW.group_id AND member.state = 'active'
                    AND member.starts_at <= NEW.proposed_at
                    AND (member.expires_at IS NULL OR member.expires_at > NEW.proposed_at)
            ) OR EXISTS (SELECT 1 FROM {_RESOLUTION} r WHERE r.assessment_id = NEW.subject_id) THEN
                RAISE EXCEPTION 'Invalid Group governance proposal evidence' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql
        """
    )
    op.execute(
        f"""
        CREATE FUNCTION uvse_finance_check_group_governance_vote() RETURNS trigger AS $$
        BEGIN
            IF NOT EXISTS (
                SELECT 1 FROM {_CASE} decision
                    JOIN uvse_audit_record audit ON audit.id = NEW.audit_record_id
                    JOIN uvse_executive_appointment office ON office.id = NEW.office_appointment_id
                    JOIN uvse_membership member ON member.id = NEW.voter_membership_id
                WHERE decision.id = NEW.case_id AND decision.proposed_at <= NEW.approved_at
                    AND NEW.voter_person_key = uvse_finance_group_person_key(NEW.voter_id)
                    AND NOT uvse_finance_group_same_person(NEW.voter_id, decision.proposer_id)
                    AND NOT uvse_finance_group_same_person(NEW.voter_id, decision.beneficiary_id)
                    AND NOT uvse_finance_group_has_other_seat(
                        NEW.voter_id, decision.group_id, office.id, clock_timestamp()
                    )
                    AND (
                        (office.member_user_id = NEW.voter_id AND office.membership_id = member.id)
                        OR uvse_finance_group_same_person(office.member_user_id, decision.proposer_id)
                        OR uvse_finance_group_same_person(office.member_user_id, decision.beneficiary_id)
                    )
                    AND audit.actor_type = 'user' AND audit.actor_id = NEW.voter_id
                    AND audit.resource_type = 'finance_group_governance_case'
                    AND audit.resource_id = NEW.case_id AND audit.scope_id = decision.group_id
                    AND audit.action = 'finance.contribution.mgr.penalty_waiver_approved'
                    AND audit.outcome = 'success'
                    AND audit.details ->> 'terms_sha256' = 'sha256:' || decision.terms_digest
                    AND office.organization_id = decision.group_id AND office.organization_kind = 'group'
                    AND office.office = NEW.office AND office.state = 'active'
                    AND office.appointed_at <= NEW.approved_at
                    AND member.group_id = decision.group_id AND member.state = 'active'
                    AND member.starts_at <= NEW.approved_at
                    AND (member.expires_at IS NULL OR member.expires_at > NEW.approved_at)
                    AND NOT EXISTS (
                        SELECT 1 FROM {_RESOLUTION} r WHERE r.assessment_id = decision.subject_id
                    )
            ) THEN
                RAISE EXCEPTION 'Invalid Group governance vote evidence' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql
        """
    )
    op.execute(
        """
        CREATE FUNCTION uvse_finance_group_member_current(
            membership_ref uuid, identity_ref uuid, group_ref uuid, checked_at timestamptz
        ) RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT EXISTS (
                SELECT 1 FROM uvse_membership member
                    JOIN uvse_identity identity ON identity.id = member.user_id
                WHERE member.id = membership_ref AND member.user_id = identity_ref
                    AND member.group_id = group_ref AND member.state = 'active'
                    AND identity.status = 'active' AND member.starts_at <= checked_at
                    AND (member.expires_at IS NULL OR member.expires_at > checked_at)
            )
        $$
        """
    )
    op.execute(
        """
        CREATE FUNCTION uvse_finance_group_has_other_seat(
            voter_ref uuid, group_ref uuid, target_ref uuid, checked_at timestamptz
        ) RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT EXISTS (
                SELECT 1 FROM uvse_executive_appointment office
                WHERE office.id <> target_ref AND office.organization_id = group_ref
                    AND office.organization_kind = 'group' AND office.state = 'active'
                    AND office.appointed_at <= checked_at
                    AND uvse_finance_group_member_current(
                        office.membership_id, office.member_user_id, group_ref, checked_at
                    )
                    AND uvse_finance_group_same_person(voter_ref, office.member_user_id)
            )
        $$
        """
    )
    op.execute(
        f"""
        CREATE FUNCTION uvse_finance_check_group_penalty_waiver() RETURNS trigger AS $$
        DECLARE
            checked_at timestamptz;
        BEGIN
            PERFORM 1 FROM uvse_identity current_identity
            WHERE current_identity.id IN (
                SELECT proposer_id FROM {_CASE} WHERE id = NEW.case_id
                UNION SELECT voter_id FROM {_VOTE} WHERE case_id = NEW.case_id
                UNION SELECT seat.member_user_id
                    FROM {_VOTE} vote
                    JOIN uvse_executive_appointment seat ON seat.id = vote.office_appointment_id
                    WHERE vote.case_id = NEW.case_id
            ) ORDER BY current_identity.id FOR SHARE;
            PERFORM 1 FROM uvse_organization
            WHERE id = (SELECT group_id FROM {_CASE} WHERE id = NEW.case_id) FOR SHARE;
            PERFORM 1 FROM uvse_membership member
            WHERE member.id IN (
                SELECT proposer_membership_id FROM {_CASE} WHERE id = NEW.case_id
                UNION SELECT voter_membership_id FROM {_VOTE} WHERE case_id = NEW.case_id
                UNION SELECT seat.membership_id
                    FROM {_VOTE} vote
                    JOIN uvse_executive_appointment seat ON seat.id = vote.office_appointment_id
                    WHERE vote.case_id = NEW.case_id
            ) ORDER BY member.id FOR SHARE;
            PERFORM 1 FROM uvse_executive_appointment seat
            WHERE seat.id IN (
                SELECT proposer_appointment_id FROM {_CASE} WHERE id = NEW.case_id
                UNION SELECT office_appointment_id FROM {_VOTE} WHERE case_id = NEW.case_id
            ) ORDER BY seat.id FOR SHARE;
            checked_at := clock_timestamp();
            IF NOT EXISTS (
                SELECT 1 FROM {_CASE} decision
                    JOIN uvse_audit_record audit ON audit.id = NEW.audit_record_id
                    JOIN uvse_organization organization ON organization.id = decision.group_id
                    JOIN uvse_executive_appointment proposer ON proposer.id = decision.proposer_appointment_id
                WHERE decision.id = NEW.case_id AND decision.subject_id = NEW.assessment_id
                    AND decision.proposed_at <= NEW.waived_at AND NEW.waived_at <= checked_at
                    AND organization.kind = 'group' AND organization.state = 'active'
                    AND proposer.organization_id = decision.group_id AND proposer.organization_kind = 'group'
                    AND proposer.member_user_id = decision.proposer_id
                    AND proposer.membership_id = decision.proposer_membership_id
                    AND proposer.state = 'active' AND proposer.appointed_at <= checked_at
                    AND uvse_finance_group_member_current(
                        proposer.membership_id, proposer.member_user_id, decision.group_id, checked_at
                    )
                    AND audit.actor_type = 'user' AND audit.scope_id = decision.group_id
                    AND audit.resource_type = 'finance_group_governance_case'
                    AND audit.resource_id = NEW.case_id
                    AND audit.action = 'finance.contribution.mgr.penalty_waived'
                    AND audit.outcome = 'success'
                    AND audit.details ->> 'terms_sha256' = 'sha256:' || decision.terms_digest
                    AND EXISTS (
                        SELECT 1 FROM {_VOTE} vote
                        WHERE vote.case_id = NEW.case_id AND vote.voter_id = audit.actor_id
                    )
                    AND 3 = (
                        SELECT count(*) FROM {_VOTE} vote
                            JOIN uvse_executive_appointment office ON office.id = vote.office_appointment_id
                        WHERE vote.case_id = NEW.case_id AND vote.approved_at <= NEW.waived_at
                            AND office.organization_id = decision.group_id
                            AND office.organization_kind = 'group' AND office.office = vote.office
                            AND office.state = 'active' AND office.appointed_at <= checked_at
                            AND uvse_finance_group_member_current(
                                office.membership_id, office.member_user_id, decision.group_id, checked_at
                            )
                            AND uvse_finance_group_member_current(
                                vote.voter_membership_id, vote.voter_id, decision.group_id, checked_at
                            )
                            AND vote.voter_person_key = uvse_finance_group_person_key(vote.voter_id)
                            AND NOT uvse_finance_group_same_person(vote.voter_id, decision.proposer_id)
                            AND NOT uvse_finance_group_same_person(vote.voter_id, decision.beneficiary_id)
                            AND NOT uvse_finance_group_has_other_seat(
                                vote.voter_id, decision.group_id, office.id, checked_at
                            )
                            AND (
                                (office.member_user_id = vote.voter_id AND office.membership_id = vote.voter_membership_id)
                                OR uvse_finance_group_same_person(office.member_user_id, decision.proposer_id)
                                OR uvse_finance_group_same_person(office.member_user_id, decision.beneficiary_id)
                            )
                    )
                    AND NOT EXISTS (
                        SELECT 1 FROM {_VOTE} first
                        JOIN {_VOTE} second ON second.case_id = first.case_id AND second.office > first.office
                        WHERE first.case_id = decision.id
                            AND uvse_finance_group_same_person(first.voter_id, second.voter_id)
                    )
            ) THEN
                RAISE EXCEPTION 'Group penalty waiver requires three scoped approvals' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql
        """
    )
    op.execute(
        f"""
        CREATE FUNCTION uvse_finance_claim_group_penalty_resolution() RETURNS trigger AS $$
        BEGIN
            INSERT INTO {_RESOLUTION} (assessment_id, kind) VALUES (NEW.assessment_id, TG_ARGV[0]);
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql
        """
    )
    op.execute(
        f"""
        CREATE FUNCTION uvse_finance_prove_group_penalty_resolution() RETURNS trigger AS $$
        BEGIN
            IF (NEW.kind = 'paid' AND NOT EXISTS (
                SELECT 1 FROM {_PAYMENT} payment WHERE payment.assessment_id = NEW.assessment_id
            )) OR (NEW.kind = 'waived' AND NOT EXISTS (
                SELECT 1 FROM {_WAIVER} waiver WHERE waiver.assessment_id = NEW.assessment_id
            )) THEN
                RAISE EXCEPTION 'Missing terminal Group penalty evidence' USING ERRCODE = '23514';
            END IF;
            RETURN NULL;
        END;
        $$ LANGUAGE plpgsql
        """
    )
    for table, guard in (
        (_CASE, "group_governance_case"),
        (_VOTE, "group_governance_vote"),
        (_WAIVER, "group_penalty_waiver"),
    ):
        op.execute(
            f"CREATE TRIGGER a_group_governance_proof BEFORE INSERT ON {table} "
            f"FOR EACH ROW EXECUTE FUNCTION uvse_finance_check_{guard}()"
        )
    for table, kind in ((_PAYMENT, "paid"), (_WAIVER, "waived")):
        op.execute(
            f"CREATE TRIGGER b_group_penalty_claim BEFORE INSERT ON {table} "
            f"FOR EACH ROW EXECUTE FUNCTION uvse_finance_claim_group_penalty_resolution('{kind}')"
        )
    op.execute(
        f"CREATE CONSTRAINT TRIGGER trg_group_penalty_resolution_proof AFTER INSERT ON {_RESOLUTION} "
        "DEFERRABLE INITIALLY DEFERRED FOR EACH ROW "
        "EXECUTE FUNCTION uvse_finance_prove_group_penalty_resolution()"
    )


def downgrade() -> None:
    op.execute(
        f"LOCK TABLE {_CASE}, {_VOTE}, {_WAIVER}, {_RESOLUTION}, {_PAYMENT} IN ACCESS EXCLUSIVE MODE"
    )
    op.execute(
        f"""
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM {_CASE}) THEN
                RAISE EXCEPTION 'Group governance history prevents downgrade' USING ERRCODE = '55000';
            END IF;
        END;
        $$
        """
    )
    op.execute(f"DROP TRIGGER b_group_penalty_claim ON {_PAYMENT}")
    for table in (_VOTE, _WAIVER, _CASE, _RESOLUTION):
        op.drop_table(table)
    for function in (
        "check_group_governance_case",
        "check_group_governance_vote",
        "check_group_penalty_waiver",
        "claim_group_penalty_resolution",
        "prove_group_penalty_resolution",
    ):
        op.execute(f"DROP FUNCTION uvse_finance_{function}()")
    op.execute("DROP FUNCTION uvse_finance_group_has_other_seat(uuid, uuid, uuid, timestamptz)")
    op.execute("DROP FUNCTION uvse_finance_group_member_current(uuid, uuid, uuid, timestamptz)")
    op.execute("DROP FUNCTION uvse_finance_group_same_person(uuid, uuid)")
    op.execute("DROP FUNCTION uvse_finance_group_person_key(uuid)")
