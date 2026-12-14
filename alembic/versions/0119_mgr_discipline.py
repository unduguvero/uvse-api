"""Retain recovery strike thresholds and govern MGR discipline separately."""

from collections.abc import Sequence
from datetime import datetime
from uuid import UUID

import sqlalchemy as sa

from alembic import op

revision: str = "0119_mgr_discipline"
down_revision: str | None = "0116_collective_goal_plan"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_CASE = "uvse_finance_mgr_discipline_case"
_NOTICE = "uvse_finance_mgr_discipline_notice"
_RESPONSE = "uvse_finance_mgr_discipline_response"
_VOTE = "uvse_finance_mgr_discipline_vote"
_DECISION = "uvse_finance_mgr_discipline_decision"
_ATTEMPT = "uvse_finance_mgr_recovery_attempt"
_SEAL = "uvse_finance_mgr_discipline_roster_seal"
_FENCE = "uvse_finance_mgr_discipline_fence_order"
_RECIPIENT = "uvse_finance_merry_go_round_recipient"
_PROGRAM = "uvse_finance_contribution_program"
_TERMS_NOTICE = "uvse_finance_mgr_terms_notice"
_INBOX = "uvse_notification_inbox"
_CONSTRAINT = "ck_uvse_notification_inbox_notice_kind"
_KIND = "finance.contribution.mgr.discipline_notice"
_AUDIT = "finance.contribution.mgr.discipline"
_RESOURCE = "finance_mgr_discipline_case"


def _ref(name: str, table: str, *, key: str = "id", primary: bool = False) -> sa.Column[UUID]:
    return sa.Column(
        name,
        sa.Uuid(),
        sa.ForeignKey(f"{table}.{key}", ondelete="RESTRICT"),
        nullable=False,
        primary_key=primary,
    )


def _instant(name: str) -> sa.Column[datetime]:
    return sa.Column(
        name,
        sa.DateTime(timezone=True),
        server_default=sa.text("clock_timestamp()"),
        nullable=False,
    )


def _notice_expression() -> str:
    expression = op.get_bind().scalar(
        sa.text(
            "SELECT pg_get_expr(conbin, conrelid) FROM pg_constraint "
            "WHERE conname = :constraint AND conrelid = 'uvse_notification_inbox'::regclass"
        ),
        {"constraint": _CONSTRAINT},
    )
    if not isinstance(expression, str):
        raise RuntimeError("notification notice-kind constraint is missing")
    return expression


def _replace_notice_constraint(expression: str) -> None:
    op.drop_constraint(op.f(_CONSTRAINT), _INBOX, type_="check")
    op.create_check_constraint(op.f(_CONSTRAINT), _INBOX, expression)


def upgrade() -> None:
    _replace_notice_constraint(f"({_notice_expression()}) OR notice_kind = '{_KIND}'")
    op.create_table(
        _CASE,
        sa.Column("id", sa.Uuid(), primary_key=True, server_default=sa.text("gen_random_uuid()")),
        _ref("program_id", "uvse_finance_contribution_program"),
        _ref("group_id", "uvse_organization"),
        _ref("cbo_id", "uvse_organization"),
        sa.Column("membership_id", sa.Uuid(), nullable=False),
        sa.Column("member_id", sa.Uuid(), nullable=False),
        sa.Column("rotation_number", sa.Integer(), nullable=False),
        *(
            _ref(f"strike_{name}_id", _ATTEMPT, key="obligation_id")
            for name in ("one", "two", "three")
        ),
        _instant("captured_at"),
        sa.ForeignKeyConstraint(
            ["membership_id", "member_id"],
            ["uvse_membership.id", "uvse_membership.user_id"],
            name="fk_mgr_discipline_case_member",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint(
            "program_id", "member_id", "rotation_number", name="uq_mgr_discipline_rotation_member"
        ),
        sa.CheckConstraint("rotation_number > 0", name="rotation"),
        sa.CheckConstraint(
            "strike_one_id <> strike_two_id AND strike_one_id <> strike_three_id "
            "AND strike_two_id <> strike_three_id",
            name="strikes",
        ),
    )
    op.create_index("ix_mgr_discipline_group_member", _CASE, ["group_id", "member_id"])
    op.create_table(
        _NOTICE,
        _ref("case_id", _CASE, primary=True),
        _ref("inbox_id", _INBOX),
        _ref("audit_id", "uvse_audit_record"),
        _instant("inbox_created_at"),
        sa.Column(
            "publication_xid",
            sa.String(20),
            nullable=False,
            server_default=sa.text("pg_current_xact_id()::text"),
        ),
        sa.Column("observed_at", sa.DateTime(timezone=True)),
        sa.UniqueConstraint("inbox_id", name="uq_mgr_discipline_notice_inbox"),
        sa.UniqueConstraint("audit_id", name="uq_mgr_discipline_notice_audit"),
        sa.CheckConstraint(
            "observed_at IS NULL OR observed_at >= inbox_created_at", name="observed"
        ),
    )
    op.create_table(
        _RESPONSE,
        _ref("case_id", _NOTICE, key="case_id", primary=True),
        sa.Column("statement", sa.String(300), nullable=False),
        _instant("submitted_at"),
        _ref("audit_id", "uvse_audit_record"),
        sa.CheckConstraint("length(btrim(statement)) BETWEEN 1 AND 300", name="statement"),
        sa.UniqueConstraint("audit_id", name="uq_mgr_discipline_response_audit"),
    )
    op.create_table(
        _VOTE,
        _ref("case_id", _NOTICE, key="case_id", primary=True),
        sa.Column("office", sa.String(24), primary_key=True),
        _ref("appointment_id", "uvse_executive_appointment"),
        sa.Column("voter_id", sa.Uuid(), nullable=False),
        sa.Column("membership_id", sa.Uuid(), nullable=False),
        sa.Column("person_key", sa.Uuid(), nullable=False),
        sa.Column("approved", sa.Boolean(), nullable=False),
        _instant("voted_at"),
        _ref("audit_id", "uvse_audit_record"),
        sa.ForeignKeyConstraint(
            ["membership_id", "voter_id"],
            ["uvse_membership.id", "uvse_membership.user_id"],
            name="fk_mgr_discipline_voter_member",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint("case_id", "voter_id", name="uq_mgr_discipline_voter"),
        sa.UniqueConstraint("case_id", "person_key", name="uq_mgr_discipline_person"),
        sa.UniqueConstraint("audit_id", name="uq_mgr_discipline_vote_audit"),
        sa.CheckConstraint("office IN ('chairperson','secretary','treasurer')", name="office"),
    )
    op.create_table(
        _DECISION,
        _ref("case_id", _CASE, primary=True),
        _ref("reviewer_id", "uvse_identity"),
        _ref("assignment_id", "uvse_admin_assignment"),
        sa.Column("confirmed", sa.Boolean(), nullable=False),
        sa.Column("fence_order", sa.BigInteger(), nullable=False),
        sa.CheckConstraint("fence_order > 0", name="fence_order"),
        _instant("decided_at"),
        _ref("audit_id", "uvse_audit_record"),
        sa.UniqueConstraint("audit_id", name="uq_mgr_discipline_decision_audit"),
    )
    _threshold()
    _notice()
    _roster_sealing()
    _governance()
    for table in (_CASE, _NOTICE, _RESPONSE, _VOTE, _DECISION):
        operations = "DELETE" if table == _NOTICE else "UPDATE OR DELETE"
        op.execute(
            f"CREATE TRIGGER trg_mgr_discipline_immutable BEFORE {operations} ON {table} "
            "FOR EACH ROW EXECUTE FUNCTION uvse_group_penalty_history()"
        )
        op.execute(
            f"CREATE TRIGGER trg_mgr_discipline_no_truncate BEFORE TRUNCATE ON {table} "
            "FOR EACH STATEMENT EXECUTE FUNCTION uvse_group_penalty_history()"
        )


def _threshold() -> None:
    op.execute(f"""
        CREATE FUNCTION uvse_mgr_discipline_later_rotation_opened(
            program_ref uuid, rotation integer, earned_at timestamptz
        ) RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT EXISTS (
                SELECT 1 FROM uvse_finance_merry_go_round_round turn
                JOIN uvse_finance_merry_go_round_recipient recipient ON recipient.id = turn.recipient_id
                    AND recipient.program_id = turn.program_id
                JOIN uvse_finance_contribution_cycle cycle ON cycle.id = turn.cycle_id
                JOIN {_PROGRAM} program ON program.id = turn.program_id AND cycle.program_id = program.id
                LEFT JOIN LATERAL (
                    SELECT min(audit.occurred_at) AS first_opened
                    FROM uvse_audit_record audit
                    WHERE audit.scope_id = program.scope_organization_id AND audit.outcome = 'success'
                        AND (
                            (audit.action = 'finance.contribution.cycle_started' AND audit.actor_type = 'system'
                             AND audit.resource_type = 'finance_contribution_cycle' AND audit.resource_id = cycle.id
                             AND audit.details->>'state' = 'active')
                            OR
                            (audit.action = 'finance.contribution.merry_go_round_approved' AND audit.actor_type = 'user'
                             AND audit.resource_type = 'finance_merry_go_round_round' AND audit.resource_id = turn.id
                             AND audit.details->>'state' = 'collecting')
                        )
                ) activation ON true
                WHERE turn.program_id = program_ref AND recipient.rotation_number > rotation
                    AND (
                        activation.first_opened <= earned_at
                        OR EXISTS (
                            SELECT 1 FROM uvse_finance_contribution_payment_allocation posted
                            WHERE posted.program_id = program.id AND posted.cycle_id = cycle.id
                                AND posted.created_at <= earned_at
                        )
                        OR (
                            activation.first_opened IS NULL AND cycle.created_at <= earned_at
                            AND cycle.starts_at <= earned_at AND turn.state IN ('collecting','release_pending','completed')
                        )
                    )
            )
        $$;

        CREATE FUNCTION uvse_mgr_discipline_threshold(program_ref uuid, member_ref uuid, rotation integer)
        RETURNS TABLE (group_id uuid, cbo_id uuid, membership_id uuid, ids uuid[]) LANGUAGE sql VOLATILE AS $$
            SELECT source.group_id, org.parent_id, source.membership_id,
                   array_agg(source.obligation_id ORDER BY source.attempted_at, source.obligation_id)
            FROM (
                SELECT attempt.obligation_id, attempt.attempted_at, notice.group_id, notice.membership_id
                FROM {_ATTEMPT} attempt
                JOIN uvse_finance_mgr_recovery_notice notice ON notice.obligation_id = attempt.obligation_id
                WHERE attempt.program_id = program_ref AND attempt.member_id = member_ref
                    AND attempt.rotation_number = rotation
                ORDER BY attempt.attempted_at, attempt.obligation_id LIMIT 3
            ) source
            JOIN uvse_organization org ON org.id = source.group_id AND org.kind = 'group'
            GROUP BY source.group_id, org.parent_id, source.membership_id
            HAVING count(*) = 3 AND NOT uvse_mgr_discipline_later_rotation_opened(
                program_ref, rotation, max(source.attempted_at)
            )
        $$;

        CREATE FUNCTION uvse_guard_mgr_discipline_threshold() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF NOT EXISTS (
                SELECT 1 FROM uvse_mgr_discipline_threshold(NEW.program_id, NEW.member_id, NEW.rotation_number) proof
                WHERE proof.group_id = NEW.group_id AND proof.cbo_id = NEW.cbo_id
                    AND proof.membership_id = NEW.membership_id
                    AND proof.ids = ARRAY[NEW.strike_one_id, NEW.strike_two_id, NEW.strike_three_id]
            ) THEN
                RAISE EXCEPTION 'MGR discipline threshold missing' USING ERRCODE = '23514';
            END IF;
            NEW.captured_at := clock_timestamp();
            RETURN NEW;
        END
        $$;

        CREATE TRIGGER trg_mgr_discipline_threshold BEFORE INSERT ON {_CASE}
            FOR EACH ROW EXECUTE FUNCTION uvse_guard_mgr_discipline_threshold();

        CREATE FUNCTION uvse_capture_mgr_discipline_threshold() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            -- Recovery already owns the program row. Capture without additional authority
            -- locks so it never waits behind a case review or another roster.
            INSERT INTO {_CASE} (program_id, group_id, cbo_id, membership_id, member_id, rotation_number,
                                 strike_one_id, strike_two_id, strike_three_id)
            SELECT NEW.program_id, proof.group_id, proof.cbo_id, proof.membership_id,
                   NEW.member_id, NEW.rotation_number, proof.ids[1], proof.ids[2], proof.ids[3]
            FROM uvse_mgr_discipline_threshold(NEW.program_id, NEW.member_id, NEW.rotation_number) proof
            ON CONFLICT (program_id, member_id, rotation_number) DO NOTHING;
            RETURN NEW;
        END
        $$;
        CREATE TRIGGER trg_mgr_discipline_capture AFTER INSERT ON {_ATTEMPT}
            FOR EACH ROW EXECUTE FUNCTION uvse_capture_mgr_discipline_threshold();

        -- Recover thresholds earned before a later rotation opened. The later
        -- rotation's present state cannot tell when its reset actually occurred.
        INSERT INTO {_CASE} (program_id, group_id, cbo_id, membership_id, member_id, rotation_number,
                             strike_one_id, strike_two_id, strike_three_id)
        SELECT attempt.program_id, proof.group_id, proof.cbo_id, proof.membership_id,
               attempt.member_id, attempt.rotation_number, proof.ids[1], proof.ids[2], proof.ids[3]
        FROM (
            SELECT DISTINCT program_id, member_id, rotation_number FROM {_ATTEMPT}
        ) attempt
        JOIN LATERAL uvse_mgr_discipline_threshold(attempt.program_id, attempt.member_id, attempt.rotation_number) proof ON true;
    """)


def _notice() -> None:
    op.execute(f"""
        CREATE FUNCTION uvse_mgr_discipline_audit(case_row {_CASE}, audit_ref uuid, actor_ref uuid, event_name text)
        RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT EXISTS (
                SELECT 1 FROM uvse_audit_record audit
                WHERE audit.id = audit_ref AND audit.actor_id IS NOT DISTINCT FROM actor_ref
                    AND audit.actor_type = CASE WHEN actor_ref IS NULL THEN 'system' ELSE 'user' END
                    AND audit.resource_type = '{_RESOURCE}' AND audit.resource_id = case_row.id
                    AND audit.scope_id = case_row.group_id AND audit.action = event_name AND audit.outcome = 'success'
            )
        $$;

        CREATE FUNCTION uvse_mgr_discipline_inbox_intact(case_row {_CASE}, notice {_NOTICE})
        RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT EXISTS (
                SELECT 1 FROM {_INBOX} inbox
                WHERE inbox.id = notice.inbox_id AND inbox.recipient_id = case_row.member_id AND inbox.audience = 'client'
                    AND inbox.notice_kind = '{_KIND}' AND inbox.resource_type = '{_RESOURCE}'
                    AND inbox.resource_id = case_row.id AND inbox.organization_id = case_row.group_id
                    AND inbox.audit_record_id = notice.audit_id AND inbox.created_at = notice.inbox_created_at
            )
        $$;

        CREATE FUNCTION uvse_guard_mgr_discipline_inbox() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP = 'UPDATE'
                AND to_jsonb(NEW) - ARRAY['read_at','archived_at'] = to_jsonb(OLD) - ARRAY['read_at','archived_at']
            THEN
                RETURN NEW;
            END IF;
            RAISE EXCEPTION 'MGR discipline inbox history is immutable' USING ERRCODE = '23514';
        END
        $$;
        CREATE TRIGGER trg_mgr_discipline_inbox BEFORE UPDATE OR DELETE ON {_INBOX}
            FOR EACH ROW WHEN (OLD.notice_kind = '{_KIND}') EXECUTE FUNCTION uvse_guard_mgr_discipline_inbox();

        CREATE FUNCTION uvse_mgr_discipline_notice_visible(inbox_ref uuid, actor_ref uuid, session_ref uuid, generation integer)
        RETURNS boolean LANGUAGE sql VOLATILE AS $$
            SELECT EXISTS (
                SELECT 1 FROM {_NOTICE} notice
                JOIN {_CASE} case_row ON case_row.id = notice.case_id
                JOIN uvse_session login ON login.id = session_ref AND login.user_id = case_row.member_id
                JOIN uvse_identity account ON account.id = login.user_id
                WHERE notice.inbox_id = inbox_ref AND case_row.member_id = actor_ref
                    AND login.audience = 'client' AND login.purpose = 'business'
                    AND login.membership_id = case_row.membership_id AND login.credential_generation = generation
                    AND login.security_version = account.security_version AND login.revoked_at IS NULL
                    AND login.expires_at > clock_timestamp()
                    AND uvse_mgr_discipline_inbox_intact(case_row, notice)
                    AND uvse_mgr_penalty_group_current(case_row.group_id)
                    AND uvse_finance_group_member_current(case_row.membership_id, case_row.member_id, case_row.group_id, clock_timestamp())
            )
        $$;

        CREATE FUNCTION uvse_guard_mgr_discipline_notice() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE case_row {_CASE}; checked_at timestamptz := clock_timestamp();
        BEGIN
            SELECT * INTO STRICT case_row FROM {_CASE} WHERE id = NEW.case_id;
            IF TG_OP = 'INSERT' THEN
                SELECT created_at INTO STRICT NEW.inbox_created_at FROM {_INBOX} WHERE id = NEW.inbox_id;
                NEW.publication_xid := pg_current_xact_id()::text;
                NEW.observed_at := NULL;
            ELSIF OLD.observed_at IS NULL AND NEW.observed_at IS NOT NULL
                AND to_jsonb(NEW) - 'observed_at' = to_jsonb(OLD) - 'observed_at'
                AND OLD.publication_xid <> pg_current_xact_id()::text
                AND pg_visible_in_snapshot(OLD.publication_xid::xid8, pg_current_snapshot())
            THEN
                NEW.observed_at := checked_at;
            ELSE
                RAISE EXCEPTION 'MGR discipline notice cannot be changed or observed yet' USING ERRCODE = '23514';
            END IF;
            IF NEW.inbox_created_at NOT BETWEEN case_row.captured_at AND checked_at
                OR NOT uvse_mgr_discipline_audit(case_row, NEW.audit_id, NULL, '{_KIND}')
                OR NOT uvse_mgr_discipline_inbox_intact(case_row, NEW)
                OR NOT uvse_mgr_penalty_group_current(case_row.group_id)
                OR NOT uvse_finance_group_member_current(case_row.membership_id, case_row.member_id, case_row.group_id, checked_at)
            THEN
                RAISE EXCEPTION 'MGR discipline notice proof missing' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END
        $$;
        CREATE TRIGGER trg_mgr_discipline_notice_proof BEFORE INSERT OR UPDATE ON {_NOTICE}
            FOR EACH ROW EXECUTE FUNCTION uvse_guard_mgr_discipline_notice();

        CREATE FUNCTION uvse_mgr_discipline_grace(observed_at timestamptz) RETURNS timestamptz
        LANGUAGE sql IMMUTABLE AS $$
            SELECT ((observed_at AT TIME ZONE 'Africa/Nairobi') + interval '7 days') AT TIME ZONE 'Africa/Nairobi'
        $$;
    """)


def _roster_sealing() -> None:
    op.execute(f"CREATE SEQUENCE {_FENCE} AS bigint")
    op.create_table(
        _SEAL,
        _ref("program_id", _PROGRAM, primary=True),
        sa.Column("rotation_number", sa.Integer(), primary_key=True),
        sa.Column("fence_order", sa.BigInteger(), nullable=True),
        sa.CheckConstraint("rotation_number > 0", name="rotation"),
        sa.CheckConstraint("fence_order IS NULL OR fence_order > 0", name="fence_order"),
    )
    op.execute(f"""
        INSERT INTO {_SEAL} (program_id, rotation_number)
        SELECT DISTINCT program_id, rotation_number FROM {_RECIPIENT};

        CREATE FUNCTION uvse_try_lock_mgr_discipline_roster(group_ref uuid)
        RETURNS boolean LANGUAGE sql VOLATILE AS $$
            SELECT pg_try_advisory_xact_lock(hashtextextended('uvse-mgr-discipline-roster:' || group_ref::text, 0))
        $$;

        CREATE FUNCTION uvse_mgr_discipline_exclusions(group_ref uuid, program_ref uuid, rotation integer, before_order bigint)
        RETURNS SETOF uuid LANGUAGE sql VOLATILE AS $$
            SELECT DISTINCT case_row.member_id FROM {_CASE} case_row
            JOIN {_DECISION} decision ON decision.case_id = case_row.id AND decision.confirmed
            JOIN {_PROGRAM} program ON program.id = program_ref AND program.scope_organization_id = case_row.group_id
                AND program.program_type = 'merry_go_round'
            WHERE case_row.group_id = group_ref AND (before_order IS NULL OR decision.fence_order < before_order)
                AND (case_row.program_id <> program.id OR case_row.rotation_number < rotation)
        $$;

        CREATE FUNCTION uvse_guard_mgr_discipline_roster_seal() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF pg_trigger_depth() < 2 OR NEW.fence_order IS NULL THEN
                RAISE EXCEPTION 'MGR discipline roster must seal through recipient creation' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END
        $$;
        CREATE TRIGGER trg_mgr_discipline_roster_seal_proof BEFORE INSERT ON {_SEAL}
            FOR EACH ROW EXECUTE FUNCTION uvse_guard_mgr_discipline_roster_seal();
        CREATE TRIGGER trg_mgr_discipline_roster_seal_immutable BEFORE UPDATE OR DELETE ON {_SEAL}
            FOR EACH ROW EXECUTE FUNCTION uvse_group_penalty_history();
        CREATE TRIGGER trg_mgr_discipline_roster_seal_no_truncate BEFORE TRUNCATE ON {_SEAL}
            FOR EACH STATEMENT EXECUTE FUNCTION uvse_group_penalty_history();

        CREATE FUNCTION uvse_seal_mgr_discipline_roster() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE group_ref uuid; cutoff bigint;
        BEGIN
            SELECT scope_organization_id INTO STRICT group_ref FROM {_PROGRAM}
            WHERE id = NEW.program_id AND program_type = 'merry_go_round' FOR UPDATE;
            IF NOT uvse_try_lock_mgr_discipline_roster(group_ref) THEN
                RAISE EXCEPTION 'MGR discipline Group roster is busy' USING ERRCODE = '55P03';
            END IF;
            SELECT coalesce(fence_order, 0) INTO cutoff FROM {_SEAL}
            WHERE program_id = NEW.program_id AND rotation_number = NEW.rotation_number;
            IF NOT FOUND THEN
                cutoff := nextval('{_FENCE}');
                INSERT INTO {_SEAL} (program_id, rotation_number, fence_order)
                VALUES (NEW.program_id, NEW.rotation_number, cutoff);
            END IF;
            IF NEW.identity_id IN (
                SELECT uvse_mgr_discipline_exclusions(group_ref, NEW.program_id, NEW.rotation_number, cutoff)
            ) THEN
                RAISE EXCEPTION 'MGR future roster includes a member with confirmed exclusion' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END
        $$;
        CREATE TRIGGER trg_mgr_discipline_seal BEFORE INSERT ON {_RECIPIENT}
            FOR EACH ROW EXECUTE FUNCTION uvse_seal_mgr_discipline_roster();


        CREATE FUNCTION uvse_guard_mgr_discipline_terms_recipient() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE proposal uvse_finance_mgr_terms_proposal; cutoff bigint;
        BEGIN
            SELECT * INTO STRICT proposal FROM uvse_finance_mgr_terms_proposal WHERE id = NEW.proposal_id;
            IF NOT uvse_try_lock_mgr_discipline_roster(proposal.group_id) THEN
                RAISE EXCEPTION 'MGR discipline Group roster is busy' USING ERRCODE = '55P03';
            END IF;
            SELECT coalesce(fence_order, 0) INTO cutoff FROM {_SEAL}
            WHERE program_id = proposal.program_id AND rotation_number = proposal.rotation_number;
            IF NEW.identity_id IN (
                SELECT uvse_mgr_discipline_exclusions(proposal.group_id, proposal.program_id, proposal.rotation_number, cutoff)
            ) THEN
                RAISE EXCEPTION 'MGR prospective terms recipient has a confirmed exclusion' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END
        $$;
        CREATE TRIGGER trg_mgr_discipline_terms_recipient BEFORE INSERT OR UPDATE ON {_TERMS_NOTICE}
            FOR EACH ROW EXECUTE FUNCTION uvse_guard_mgr_discipline_terms_recipient();
    """)
    _guard_roster(exclusions=True)


def _guard_roster(*, exclusions: bool) -> None:
    """Keep 0107's roster proof and add the exact cutoff at which membership sealed."""
    declarations = "group_ref uuid; cutoff bigint;" if exclusions else ""
    read_seal = (
        f"""
        SELECT scope_organization_id INTO STRICT group_ref FROM {_PROGRAM} WHERE id = NEW.program_id;
        SELECT coalesce(fence_order, 0) INTO STRICT cutoff FROM {_SEAL}
        WHERE program_id = NEW.program_id AND rotation_number = recipient_rotation;
    """
        if exclusions
        else ""
    )
    discipline = (
        """
        AND identity_id NOT IN (
            SELECT uvse_mgr_discipline_exclusions(group_ref, NEW.program_id, recipient_rotation, cutoff)
        )
    """
        if exclusions
        else ""
    )
    op.execute(f"""
        CREATE OR REPLACE FUNCTION uvse_finance_guard_mgr_departure_roster()
        RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE recipient_rotation integer; roster_complete boolean; {declarations}
        BEGIN
            PERFORM 1 FROM {_PROGRAM} WHERE id = NEW.program_id FOR UPDATE;
            SELECT rotation_number INTO recipient_rotation FROM {_RECIPIENT}
            WHERE id = NEW.recipient_id AND program_id = NEW.program_id;
            IF recipient_rotation IS NULL THEN
                RAISE EXCEPTION 'Merry-go-round round recipient is unavailable' USING ERRCODE = '23503';
            END IF;
            {read_seal}
            WITH expected AS (
                SELECT prior.membership_id, prior.identity_id FROM {_RECIPIENT} prior
                WHERE prior.program_id = NEW.program_id AND prior.rotation_number = GREATEST(recipient_rotation - 1, 1)
                  AND (recipient_rotation = 1 OR NOT EXISTS (
                      SELECT 1 FROM uvse_finance_merry_go_round_exit departure
                      WHERE departure.program_id = NEW.program_id AND departure.recipient_id = prior.id
                  ))
                  {discipline}
                UNION
                SELECT membership_id, identity_id FROM uvse_finance_mgr_enrollment
                WHERE program_id = NEW.program_id AND rotation_number = recipient_rotation AND state = 'applied'
                  {discipline}
            ), actual AS (
                SELECT membership_id, identity_id FROM {_RECIPIENT}
                WHERE program_id = NEW.program_id AND rotation_number = recipient_rotation
            )
            SELECT (SELECT COUNT(*) >= 2 AND COUNT(*) = COUNT(DISTINCT identity_id) FROM actual)
                AND NOT EXISTS (SELECT * FROM expected EXCEPT SELECT * FROM actual)
                AND NOT EXISTS (SELECT * FROM actual EXCEPT SELECT * FROM expected)
            INTO roster_complete;
            IF NOT roster_complete THEN
                RAISE EXCEPTION 'Merry-go-round recipient sequence is incomplete' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END
        $$;
    """)


def _governance() -> None:
    op.execute(f"""
        CREATE FUNCTION uvse_mgr_discipline_vote_current(case_row {_CASE}, ballot {_VOTE}, checked_at timestamptz)
        RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT ballot.person_key = uvse_finance_group_person_key(ballot.voter_id)
                AND NOT uvse_finance_group_same_person(case_row.member_id, ballot.voter_id)
                AND uvse_finance_group_member_current(ballot.membership_id, ballot.voter_id, case_row.group_id, checked_at)
                AND EXISTS (
                    SELECT 1 FROM uvse_executive_appointment seat
                    WHERE seat.id = ballot.appointment_id AND seat.organization_id = case_row.group_id
                        AND seat.organization_kind = 'group' AND seat.office = ballot.office
                        AND seat.state = 'active' AND seat.revoked_at IS NULL AND seat.appointed_at <= checked_at
                        AND uvse_finance_group_member_current(seat.membership_id, seat.member_user_id, case_row.group_id, checked_at)
                        AND (
                            (seat.member_user_id = ballot.voter_id AND seat.membership_id = ballot.membership_id)
                            OR (uvse_finance_group_same_person(seat.member_user_id, case_row.member_id)
                                AND NOT uvse_finance_group_has_other_seat(ballot.voter_id, case_row.group_id, seat.id, checked_at))
                        )
                )
        $$;

        CREATE FUNCTION uvse_guard_mgr_discipline_governance() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE case_row {_CASE}; notice {_NOTICE}; checked_at timestamptz;
                action text; actor_ref uuid;
        BEGIN
            SELECT * INTO STRICT case_row FROM {_CASE} WHERE id = NEW.case_id FOR NO KEY UPDATE;
            SELECT * INTO STRICT notice FROM {_NOTICE} WHERE case_id = case_row.id;
            checked_at := clock_timestamp();
            IF notice.observed_at IS NULL OR NOT uvse_mgr_discipline_inbox_intact(case_row, notice)
                OR NOT uvse_mgr_penalty_group_current(case_row.group_id)
                OR NOT uvse_finance_group_member_current(case_row.membership_id, case_row.member_id, case_row.group_id, checked_at)
                OR EXISTS (SELECT 1 FROM {_DECISION} WHERE case_id = case_row.id)
                OR EXISTS (SELECT 1 FROM {_VOTE} WHERE case_id = case_row.id AND NOT approved)
            THEN
                RAISE EXCEPTION 'MGR discipline case is unavailable' USING ERRCODE = '23514';
            END IF;
            IF TG_TABLE_NAME = '{_RESPONSE}' THEN
                NEW.submitted_at := checked_at;
                action := '{_AUDIT}.response';
                actor_ref := case_row.member_id;
            ELSE
                IF checked_at < uvse_mgr_discipline_grace(notice.observed_at)
                    AND NOT EXISTS (SELECT 1 FROM {_RESPONSE} WHERE case_id = case_row.id)
                THEN
                    RAISE EXCEPTION 'MGR discipline response window is open' USING ERRCODE = '23514';
                END IF;
                IF TG_TABLE_NAME = '{_VOTE}' THEN
                    NEW.voted_at := checked_at;
                    action := CASE WHEN NEW.approved THEN '{_AUDIT}.group_approved' ELSE '{_AUDIT}.group_refused' END;
                    actor_ref := NEW.voter_id;
                    IF NOT uvse_mgr_discipline_vote_current(case_row, NEW, checked_at)
                        OR EXISTS (
                            SELECT 1 FROM {_VOTE} peer WHERE peer.case_id = case_row.id
                                AND uvse_finance_group_same_person(peer.voter_id, NEW.voter_id)
                        )
                    THEN
                        RAISE EXCEPTION 'MGR discipline Group authority is unavailable' USING ERRCODE = '23514';
                    END IF;
                ELSE
                    IF NOT uvse_try_lock_mgr_discipline_roster(case_row.group_id) THEN
                        RAISE EXCEPTION 'MGR discipline roster seal is busy' USING ERRCODE = '55P03';
                    END IF;
                    checked_at := clock_timestamp();
                    NEW.decided_at := checked_at;
                    NEW.fence_order := nextval('{_FENCE}');
                    action := CASE WHEN NEW.confirmed THEN '{_AUDIT}.cbo_confirmed' ELSE '{_AUDIT}.cbo_refused' END;
                    actor_ref := NEW.reviewer_id;
                    IF uvse_finance_group_same_person(case_row.member_id, NEW.reviewer_id)
                        OR NOT EXISTS (
                            SELECT 1 FROM uvse_admin_assignment assignment
                            JOIN uvse_identity account ON account.id = assignment.user_id
                            JOIN uvse_organization group_row ON group_row.id = case_row.group_id
                            WHERE assignment.id = NEW.assignment_id AND assignment.user_id = NEW.reviewer_id
                                AND assignment.organization_id = case_row.cbo_id AND group_row.parent_id = case_row.cbo_id
                                AND assignment.role = 'cbo_admin' AND assignment.scope_kind = 'cbo'
                                AND assignment.state = 'active' AND assignment.revoked_at IS NULL
                                AND assignment.starts_at <= checked_at AND (assignment.expires_at IS NULL OR assignment.expires_at > checked_at)
                                AND account.status = 'active'
                        )
                        OR 3 <> (
                            SELECT count(*) FROM {_VOTE} ballot WHERE ballot.case_id = case_row.id AND ballot.approved
                                AND uvse_mgr_discipline_vote_current(case_row, ballot, checked_at)
                                AND NOT uvse_finance_group_same_person(ballot.voter_id, NEW.reviewer_id)
                                AND NOT EXISTS (
                                    SELECT 1 FROM {_VOTE} peer WHERE peer.case_id = case_row.id AND peer.office <> ballot.office
                                        AND uvse_finance_group_same_person(peer.voter_id, ballot.voter_id)
                                )
                        )
                    THEN
                        RAISE EXCEPTION 'MGR discipline CBO and unanimous Group proof missing' USING ERRCODE = '23514';
                    END IF;
                END IF;
            END IF;
            IF NOT uvse_mgr_discipline_audit(case_row, NEW.audit_id, actor_ref, action)
            THEN
                RAISE EXCEPTION 'MGR discipline audit proof missing' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END
        $$;
    """)
    for table in (_RESPONSE, _VOTE, _DECISION):
        op.execute(
            f"CREATE TRIGGER trg_mgr_discipline_governance BEFORE INSERT ON {table} "
            "FOR EACH ROW EXECUTE FUNCTION uvse_guard_mgr_discipline_governance()"
        )


def downgrade() -> None:
    op.execute(f"LOCK TABLE {_ATTEMPT} IN ACCESS EXCLUSIVE MODE")
    op.execute(f"LOCK TABLE {_INBOX} IN ACCESS EXCLUSIVE MODE")
    if op.get_bind().scalar(
        sa.text(
            f"SELECT EXISTS (SELECT 1 FROM {_CASE}) "
            f"OR EXISTS (SELECT 1 FROM {_INBOX} WHERE notice_kind = :kind)"
        ),
        {"kind": _KIND},
    ):
        raise RuntimeError("MGR discipline evidence prevents downgrade")
    op.execute(f"DROP TRIGGER trg_mgr_discipline_terms_recipient ON {_TERMS_NOTICE}")
    op.execute("DROP FUNCTION uvse_guard_mgr_discipline_terms_recipient()")
    op.execute(f"DROP TRIGGER trg_mgr_discipline_seal ON {_RECIPIENT}")
    _guard_roster(exclusions=False)
    op.execute("DROP FUNCTION uvse_seal_mgr_discipline_roster()")
    op.execute("DROP FUNCTION uvse_guard_mgr_discipline_roster_seal() CASCADE")
    op.execute("DROP FUNCTION uvse_mgr_discipline_exclusions(uuid, uuid, integer, bigint)")
    op.drop_table(_SEAL)
    op.execute(f"DROP TRIGGER trg_mgr_discipline_capture ON {_ATTEMPT}")
    op.execute(f"DROP TRIGGER trg_mgr_discipline_inbox ON {_INBOX}")
    for name in (
        "uvse_guard_mgr_discipline_governance()",
        f"uvse_mgr_discipline_vote_current({_CASE}, {_VOTE}, timestamptz)",
        "uvse_mgr_discipline_grace(timestamptz)",
        "uvse_guard_mgr_discipline_notice()",
        "uvse_mgr_discipline_notice_visible(uuid, uuid, uuid, integer)",
        "uvse_guard_mgr_discipline_inbox()",
        f"uvse_mgr_discipline_inbox_intact({_CASE}, {_NOTICE})",
        f"uvse_mgr_discipline_audit({_CASE}, uuid, uuid, text)",
        "uvse_capture_mgr_discipline_threshold()",
        "uvse_guard_mgr_discipline_threshold()",
        "uvse_mgr_discipline_threshold(uuid, uuid, integer)",
        "uvse_mgr_discipline_later_rotation_opened(uuid, integer, timestamptz)",
    ):
        op.execute(f"DROP FUNCTION {name} CASCADE")
    for table in (_DECISION, _VOTE, _RESPONSE, _NOTICE, _CASE):
        op.drop_table(table)
    op.execute("DROP FUNCTION uvse_try_lock_mgr_discipline_roster(uuid)")
    op.execute(f"DROP SEQUENCE {_FENCE}")
    previous, operator, terminal = _notice_expression()[1:-1].rpartition(" OR ")
    if not operator or terminal != f"((notice_kind)::text = '{_KIND}'::text)":
        raise RuntimeError("MGR discipline inbox notice constraint has changed")
    _replace_notice_constraint(previous)
