"""Preserve exact governance, membership assent and sealed MGR rotation terms."""

from collections.abc import Sequence
from datetime import datetime
from uuid import UUID

import sqlalchemy as sa

from alembic import op

revision: str = "0110_mgr_rotation_terms"
down_revision: str | None = "0109_fixed_maturity_notice"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_PROPOSAL = "uvse_finance_mgr_terms_proposal"
_VOTE = "uvse_finance_mgr_terms_vote"
_NOTICE = "uvse_finance_mgr_terms_notice"
_OUTCOME = "uvse_finance_mgr_terms_outcome"
_PROGRAM = "uvse_finance_contribution_program"
_CYCLE = "uvse_finance_contribution_cycle"
_SNAPSHOT = "uvse_finance_contribution_cycle_participation"
_PARTICIPATION = "uvse_finance_contribution_participation"
_RECIPIENT = "uvse_finance_merry_go_round_recipient"
_ROUND = "uvse_finance_merry_go_round_round"
_INBOX = "uvse_notification_inbox"
_INBOX_CONSTRAINT = "ck_uvse_notification_inbox_notice_kind"
_KIND = "finance.contribution.mgr.rotation_terms_acceptance"


def _check(table: str, name: str, expression: str) -> sa.CheckConstraint:
    return sa.CheckConstraint(expression, name=op.f(f"ck_{table}_{name}"))


def _uuid(
    name: str,
    table: str | None = None,
    *,
    pk: bool = False,
    nullable: bool = False,
) -> sa.Column[UUID]:
    refs = [sa.ForeignKey(f"{table}.id", ondelete="RESTRICT")] if table is not None else []
    return sa.Column(name, sa.Uuid(), *refs, primary_key=pk, nullable=nullable)


def _time(name: str, *, nullable: bool = False) -> sa.Column[datetime]:
    return sa.Column(name, sa.DateTime(timezone=True), nullable=nullable)


def _member_fk(member: str, identity: str, name: str) -> sa.ForeignKeyConstraint:
    return sa.ForeignKeyConstraint(
        [member, identity],
        ["uvse_membership.id", "uvse_membership.user_id"],
        name=name,
        ondelete="RESTRICT",
    )


def upgrade() -> None:
    op.create_table(
        _PROPOSAL,
        _uuid("id", pk=True),
        _uuid("program_id", _PROGRAM),
        _uuid("group_id", "uvse_organization"),
        sa.Column("rotation_number", sa.Integer(), nullable=False),
        sa.Column("amount_minor", sa.BigInteger(), nullable=False),
        sa.Column("recurrence", sa.String(16), nullable=False),
        sa.Column("terms_digest", sa.String(64), nullable=False),
        _uuid("proposer_id"),
        _uuid("proposer_membership_id"),
        _uuid("proposer_appointment_id", "uvse_executive_appointment"),
        _time("proposed_at"),
        _uuid("audit_record_id", "uvse_audit_record"),
        _member_fk("proposer_membership_id", "proposer_id", "fk_mgr_terms_proposer_member"),
        _check(_PROPOSAL, "rotation", "rotation_number >= 2"),
        _check(_PROPOSAL, "amount", "amount_minor BETWEEN 3 AND 9000000000000000"),
        _check(_PROPOSAL, "recurrence", "recurrence IN ('weekly','monthly')"),
        _check(_PROPOSAL, "digest", "terms_digest ~ '^[a-f0-9]{64}$'"),
        sa.UniqueConstraint("program_id", "rotation_number", name="uq_mgr_terms_program_rotation"),
        sa.UniqueConstraint("audit_record_id", name="uq_mgr_terms_proposal_audit"),
    )
    op.create_table(
        _VOTE,
        _uuid("proposal_id", _PROPOSAL, pk=True),
        sa.Column("office", sa.String(24), primary_key=True),
        _uuid("appointment_id", "uvse_executive_appointment"),
        _uuid("voter_id"),
        _uuid("membership_id"),
        _uuid("voter_person_key"),
        _time("approved_at"),
        _uuid("audit_record_id", "uvse_audit_record"),
        _member_fk("membership_id", "voter_id", "fk_mgr_terms_voter_member"),
        _check(_VOTE, "office", "office IN ('chairperson','secretary','treasurer')"),
        sa.UniqueConstraint("proposal_id", "voter_person_key", name="uq_mgr_terms_vote_person"),
        sa.UniqueConstraint("proposal_id", "voter_id", name="uq_mgr_terms_vote_identity"),
        sa.UniqueConstraint("audit_record_id", name="uq_mgr_terms_vote_audit"),
    )
    op.create_table(
        _NOTICE,
        _uuid("proposal_id", _PROPOSAL, pk=True),
        _uuid("membership_id", pk=True),
        _uuid("identity_id"),
        _uuid("inbox_id", _INBOX),
        _time("accepted_at", nullable=True),
        _uuid("acceptance_audit_id", "uvse_audit_record", nullable=True),
        _member_fk("membership_id", "identity_id", "fk_mgr_terms_notice_member"),
        _check(_NOTICE, "acceptance", "(accepted_at IS NULL) = (acceptance_audit_id IS NULL)"),
        sa.UniqueConstraint("proposal_id", "identity_id", name="uq_mgr_terms_notice_identity"),
        sa.UniqueConstraint("inbox_id", name="uq_mgr_terms_inbox"),
        sa.UniqueConstraint("acceptance_audit_id", name="uq_mgr_terms_acceptance_audit"),
    )
    op.create_table(
        _OUTCOME,
        _uuid("proposal_id", _PROPOSAL, pk=True),
        _uuid("cycle_id", _CYCLE, nullable=True),
        sa.Column("state", sa.String(12), nullable=False),
        sa.Column("stale_reason", sa.String(32)),
        _time("resolved_at"),
        _uuid("audit_record_id", "uvse_audit_record"),
        _check(
            _OUTCOME,
            "state",
            "(state = 'applied' AND cycle_id IS NOT NULL AND stale_reason IS NULL) OR "
            "(state = 'stale' AND cycle_id IS NULL AND stale_reason IS NOT NULL AND stale_reason IN "
            "('approvals_incomplete','authority_changed','not_all_members_accepted','roster_unavailable'))",
        ),
        sa.UniqueConstraint("cycle_id", name="uq_mgr_terms_effective_cycle"),
        sa.UniqueConstraint("audit_record_id", name="uq_mgr_terms_outcome_audit"),
    )
    _install_terms_guards()
    _install_enrollment_terms()
    _replace_inbox_check(f"({_inbox_check()}) OR notice_kind = '{_KIND}'")


def _inbox_check() -> str:
    expression = op.get_bind().scalar(
        sa.text(
            "SELECT pg_get_expr(conbin, conrelid) FROM pg_constraint "
            f"WHERE conname = '{_INBOX_CONSTRAINT}' AND conrelid = '{_INBOX}'::regclass"
        )
    )
    if not isinstance(expression, str):
        raise RuntimeError("Missing notification notice-kind constraint")
    return expression


def _replace_inbox_check(expression: str) -> None:
    op.drop_constraint(op.f(_INBOX_CONSTRAINT), _INBOX, type_="check")
    op.create_check_constraint(op.f(_INBOX_CONSTRAINT), _INBOX, expression)


def _install_terms_guards() -> None:
    op.execute(
        """
        CREATE FUNCTION uvse_mgr_terms_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            RAISE EXCEPTION 'MGR rotation terms evidence is immutable' USING ERRCODE = '23514';
        END
        $$;
        CREATE FUNCTION uvse_mgr_terms_member(member_ref uuid, identity_ref uuid, group_ref uuid, at_time timestamptz)
        RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT EXISTS (
                SELECT 1 FROM uvse_membership m JOIN uvse_identity i ON i.id = m.user_id
                WHERE m.id = member_ref AND m.user_id = identity_ref AND m.group_id = group_ref
                    AND i.status = 'active' AND m.state = 'active' AND m.starts_at <= at_time
                    AND (m.expires_at IS NULL OR m.expires_at > at_time)
            )
        $$;
        CREATE FUNCTION uvse_mgr_terms_audit(
            audit_id uuid, resource uuid, scope uuid, actor uuid, action_name text, digest text
        ) RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT EXISTS (
                SELECT 1 FROM uvse_audit_record a
                WHERE a.id = audit_id AND a.resource_id = resource AND a.scope_id = scope
                    AND a.actor_id IS NOT DISTINCT FROM actor
                    AND a.actor_type = CASE WHEN actor IS NULL THEN 'system' ELSE 'user' END
                    AND a.resource_type = 'finance_mgr_rotation_terms'
                    AND a.action = 'finance.contribution.mgr.rotation_terms.' || action_name
                    AND a.outcome = 'success' AND a.details ->> 'terms_sha256' = 'sha256:' || digest
            )
        $$;
        """
    )
    op.execute(f"""
        CREATE FUNCTION uvse_mgr_terms_check_proposal() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE checked_at timestamptz := clock_timestamp();
        BEGIN
            IF NEW.proposed_at > checked_at OR NOT EXISTS (
                SELECT 1 FROM {_PROGRAM} p
                JOIN uvse_organization g ON g.id = p.scope_organization_id
                JOIN uvse_executive_appointment seat ON seat.id = NEW.proposer_appointment_id
                WHERE p.id = NEW.program_id AND p.scope_organization_id = NEW.group_id
                    AND p.program_type = 'merry_go_round' AND p.state IN ('active','paused')
                    AND g.kind = 'group' AND g.state = 'active'
                    AND seat.organization_id = NEW.group_id AND seat.organization_kind = 'group'
                    AND seat.member_user_id = NEW.proposer_id AND seat.membership_id = NEW.proposer_membership_id
                    AND seat.state = 'active' AND seat.appointed_at <= NEW.proposed_at
            ) OR NEW.rotation_number <> (
                SELECT COALESCE(MAX(r.rotation_number),0) + 1 FROM {_RECIPIENT} r WHERE r.program_id = NEW.program_id
            ) OR NOT uvse_mgr_terms_member(NEW.proposer_membership_id, NEW.proposer_id, NEW.group_id, NEW.proposed_at)
            OR NOT uvse_mgr_terms_member(NEW.proposer_membership_id, NEW.proposer_id, NEW.group_id, checked_at)
            OR NEW.terms_digest <> encode(sha256(convert_to(replace(jsonb_build_array(
                'uvse-mgr-rotation-terms-v1', NEW.id, NEW.program_id, NEW.group_id,
                NEW.rotation_number, 'KES', NEW.amount_minor, NEW.recurrence
            )::text, ' ', ''), 'UTF8')), 'hex')
            OR NOT uvse_mgr_terms_audit(NEW.audit_record_id, NEW.id, NEW.group_id, NEW.proposer_id, 'proposed', NEW.terms_digest)
            THEN
                RAISE EXCEPTION 'Invalid MGR rotation terms proposal evidence' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END
        $$;

        CREATE FUNCTION uvse_mgr_terms_seat_voter(
            seat_ref uuid, voter_ref uuid, membership_ref uuid, proposer_ref uuid, group_ref uuid, checked_at timestamptz
        ) RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT EXISTS (
                SELECT 1 FROM uvse_executive_appointment seat
                WHERE seat.id = seat_ref AND (
                    (seat.member_user_id = voter_ref AND seat.membership_id = membership_ref)
                    OR (uvse_finance_group_same_person(seat.member_user_id, proposer_ref)
                        AND NOT EXISTS (
                            SELECT 1 FROM uvse_executive_appointment incumbent
                            WHERE incumbent.organization_id = group_ref AND incumbent.organization_kind = 'group'
                                AND incumbent.id <> seat_ref AND incumbent.state = 'active'
                                AND incumbent.appointed_at <= checked_at
                                AND uvse_mgr_terms_member(incumbent.membership_id, incumbent.member_user_id, group_ref, checked_at)
                                AND NOT uvse_finance_group_same_person(incumbent.member_user_id, proposer_ref)
                                AND uvse_finance_group_same_person(incumbent.member_user_id, voter_ref)
                        ))
                )
            )
        $$;

        CREATE FUNCTION uvse_mgr_terms_check_vote() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE proposal {_PROPOSAL}%ROWTYPE;
                checked_at timestamptz;
        BEGIN
            SELECT * INTO STRICT proposal FROM {_PROPOSAL} WHERE id = NEW.proposal_id FOR UPDATE;
            checked_at := clock_timestamp();
            IF EXISTS (SELECT 1 FROM {_OUTCOME} WHERE proposal_id = proposal.id)
                OR EXISTS (
                    SELECT 1 FROM {_RECIPIENT} WHERE program_id = proposal.program_id AND rotation_number >= proposal.rotation_number
                )
                OR NEW.approved_at < proposal.proposed_at OR NEW.approved_at > checked_at
                OR NOT uvse_mgr_terms_member(NEW.membership_id, NEW.voter_id, proposal.group_id, NEW.approved_at)
                OR NOT uvse_mgr_terms_member(NEW.membership_id, NEW.voter_id, proposal.group_id, checked_at)
                OR uvse_finance_group_same_person(NEW.voter_id, proposal.proposer_id)
                OR NEW.voter_person_key <> uvse_finance_group_person_key(NEW.voter_id)
                OR EXISTS (
                    SELECT 1 FROM {_VOTE} v WHERE v.proposal_id = proposal.id
                      AND uvse_finance_group_same_person(v.voter_id, NEW.voter_id)
                )
                OR NOT EXISTS (
                    SELECT 1 FROM uvse_executive_appointment seat
                    WHERE seat.id = NEW.appointment_id AND seat.organization_id = proposal.group_id
                        AND seat.organization_kind = 'group' AND seat.office = NEW.office
                        AND seat.state = 'active' AND seat.appointed_at <= NEW.approved_at
                        AND uvse_mgr_terms_member(seat.membership_id, seat.member_user_id, proposal.group_id, NEW.approved_at)
                        AND uvse_mgr_terms_seat_voter(
                            seat.id, NEW.voter_id, NEW.membership_id, proposal.proposer_id,
                            proposal.group_id, NEW.approved_at
                        )
                )
                OR NOT uvse_mgr_terms_audit(NEW.audit_record_id, proposal.id, proposal.group_id, NEW.voter_id, 'approved', proposal.terms_digest)
            THEN
                RAISE EXCEPTION 'Invalid MGR rotation terms vote evidence' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END
        $$;

        CREATE FUNCTION uvse_mgr_terms_current_quorum(proposal_ref uuid, at_time timestamptz)
        RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT ((SELECT count(*) FROM {_VOTE} v WHERE v.proposal_id = p.id) = 3)
                AND EXISTS (
                    SELECT 1 FROM uvse_executive_appointment proposer
                    WHERE proposer.id = p.proposer_appointment_id AND proposer.state = 'active'
                        AND proposer.member_user_id = p.proposer_id AND proposer.organization_id = p.group_id
                        AND uvse_mgr_terms_member(proposer.membership_id, p.proposer_id, p.group_id, at_time)
                )
                AND NOT EXISTS (
                    SELECT 1 FROM {_VOTE} v
                    JOIN uvse_executive_appointment seat ON seat.id = v.appointment_id
                    WHERE v.proposal_id = p.id AND (
                        seat.state <> 'active' OR seat.appointed_at > at_time OR v.approved_at > at_time
                        OR seat.organization_id <> p.group_id OR seat.office <> v.office
                        OR NOT uvse_mgr_terms_member(seat.membership_id, seat.member_user_id, p.group_id, at_time)
                        OR NOT uvse_mgr_terms_member(v.membership_id, v.voter_id, p.group_id, at_time)
                        OR uvse_finance_group_person_key(v.voter_id) <> v.voter_person_key
                        OR uvse_finance_group_same_person(v.voter_id, p.proposer_id)
                        OR NOT uvse_mgr_terms_seat_voter(
                            seat.id, v.voter_id, v.membership_id, p.proposer_id, p.group_id, at_time
                        )
                    )
                )
                AND NOT EXISTS (
                    SELECT 1 FROM {_VOTE} a JOIN {_VOTE} b ON a.proposal_id = b.proposal_id AND a.office < b.office
                    WHERE a.proposal_id = p.id AND uvse_finance_group_same_person(a.voter_id, b.voter_id)
                )
            FROM {_PROPOSAL} p WHERE p.id = proposal_ref
        $$;

        CREATE FUNCTION uvse_mgr_terms_check_notice() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE proposal {_PROPOSAL}%ROWTYPE;
                checked_at timestamptz;
        BEGIN
            SELECT * INTO STRICT proposal FROM {_PROPOSAL} WHERE id = NEW.proposal_id FOR UPDATE;
            checked_at := clock_timestamp();
            IF EXISTS (SELECT 1 FROM {_OUTCOME} WHERE proposal_id = proposal.id)
                OR EXISTS (
                    SELECT 1 FROM {_RECIPIENT} WHERE program_id = proposal.program_id AND rotation_number >= proposal.rotation_number
                )
                OR NOT EXISTS (
                    SELECT 1 FROM {_RECIPIENT} r
                    WHERE r.program_id = proposal.program_id AND r.rotation_number = proposal.rotation_number - 1
                        AND r.membership_id = NEW.membership_id AND r.identity_id = NEW.identity_id
                        AND NOT EXISTS (SELECT 1 FROM uvse_finance_merry_go_round_exit x WHERE x.recipient_id = r.id)
                )
            THEN
                RAISE EXCEPTION 'Invalid MGR rotation terms member evidence' USING ERRCODE = '23514';
            END IF;
            IF TG_OP = 'INSERT' THEN
                IF NEW.accepted_at IS NOT NULL OR NEW.acceptance_audit_id IS NOT NULL
                    OR NOT EXISTS (
                        SELECT 1 FROM {_INBOX} i JOIN uvse_audit_record a ON a.id = i.audit_record_id
                        WHERE i.id = NEW.inbox_id AND i.recipient_id = NEW.identity_id
                            AND i.audience = 'client' AND i.notice_kind = '{_KIND}'
                            AND i.resource_type = 'finance_mgr_rotation_terms'
                            AND i.resource_id = proposal.id AND i.organization_id = proposal.group_id
                            AND i.created_at <= checked_at
                            AND uvse_mgr_terms_current_quorum(proposal.id, checked_at)
                            AND uvse_mgr_terms_member(NEW.membership_id, NEW.identity_id, proposal.group_id, checked_at)
                            AND uvse_mgr_terms_audit(a.id, proposal.id, proposal.group_id, a.actor_id, 'offered', proposal.terms_digest)
                            AND EXISTS (SELECT 1 FROM {_VOTE} v WHERE v.proposal_id = proposal.id AND v.voter_id = a.actor_id)
                    )
                THEN
                    RAISE EXCEPTION 'Invalid MGR rotation terms notice evidence' USING ERRCODE = '23514';
                END IF;
            ELSIF (NEW.proposal_id, NEW.membership_id, NEW.identity_id, NEW.inbox_id)
                IS DISTINCT FROM (OLD.proposal_id, OLD.membership_id, OLD.identity_id, OLD.inbox_id)
                OR OLD.accepted_at IS NOT NULL OR NEW.accepted_at IS NULL
                OR NEW.accepted_at > checked_at
                OR NEW.accepted_at < (SELECT created_at FROM {_INBOX} WHERE id = NEW.inbox_id)
                OR EXISTS (SELECT 1 FROM {_VOTE} WHERE proposal_id = proposal.id AND approved_at > NEW.accepted_at)
                OR NOT uvse_mgr_terms_member(NEW.membership_id, NEW.identity_id, proposal.group_id, NEW.accepted_at)
                OR NOT uvse_mgr_terms_member(NEW.membership_id, NEW.identity_id, proposal.group_id, checked_at)
                OR NOT uvse_mgr_terms_audit(NEW.acceptance_audit_id, proposal.id, proposal.group_id, NEW.identity_id, 'accepted', proposal.terms_digest)
            THEN
                RAISE EXCEPTION 'Invalid MGR rotation terms acceptance evidence' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END
        $$;

        CREATE FUNCTION uvse_mgr_terms_seal_matches(
            proposal_ref uuid, cycle_ref uuid, resolution_time timestamptz
        )
        RETURNS boolean LANGUAGE sql STABLE AS $$
            WITH proposed AS (
                SELECT * FROM {_PROPOSAL} WHERE id = proposal_ref
            ), roster AS (
                SELECT r.membership_id, r.identity_id
                FROM {_RECIPIENT} r JOIN proposed p ON r.program_id = p.program_id AND r.rotation_number = p.rotation_number
            ), assenting AS (
                SELECT n.membership_id, n.identity_id
                FROM {_NOTICE} n JOIN roster r ON r.membership_id = n.membership_id AND r.identity_id = n.identity_id
                WHERE n.proposal_id = proposal_ref AND n.accepted_at <= resolution_time
            ), snapshots AS (
                SELECT member.identity_id, s.assigned_minor
                FROM {_SNAPSHOT} s JOIN {_PARTICIPATION} member ON member.id = s.participation_id
                JOIN proposed p ON member.program_id = p.program_id
                WHERE s.cycle_id = cycle_ref AND member.target_type = 'member'
            )
            SELECT EXISTS (
                SELECT 1 FROM {_CYCLE} c JOIN proposed p ON c.program_id = p.program_id
                JOIN {_ROUND} t ON t.cycle_id = c.id AND t.program_id = p.program_id
                JOIN {_RECIPIENT} first ON first.id = t.recipient_id AND first.program_id = p.program_id
                WHERE c.id = cycle_ref AND first.rotation_number = p.rotation_number AND first.position = 1
                    AND c.target_minor = p.amount_minor * (SELECT count(*) FROM roster)
                    AND NOT EXISTS (
                        SELECT 1 FROM {_ROUND} earlier
                        JOIN {_RECIPIENT} r ON r.id = earlier.recipient_id AND r.program_id = p.program_id
                        WHERE earlier.program_id = p.program_id AND earlier.round_number < t.round_number
                            AND r.rotation_number = p.rotation_number
                    )
            )
            AND (SELECT count(*) FROM roster) >= 2
            AND NOT EXISTS (SELECT * FROM roster EXCEPT SELECT * FROM assenting)
            AND (SELECT count(*) FROM {_SNAPSHOT} WHERE cycle_id = cycle_ref) = (SELECT count(*) FROM roster)
            AND NOT EXISTS (
                SELECT r.identity_id, p.amount_minor FROM roster r CROSS JOIN proposed p
                EXCEPT SELECT * FROM snapshots
            )
            AND NOT EXISTS (
                SELECT * FROM snapshots
                EXCEPT SELECT r.identity_id, p.amount_minor FROM roster r CROSS JOIN proposed p
            )
        $$;

        CREATE FUNCTION uvse_mgr_terms_check_outcome() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE proposal {_PROPOSAL}%ROWTYPE;
                checked_at timestamptz;
        BEGIN
            SELECT * INTO STRICT proposal FROM {_PROPOSAL} WHERE id = NEW.proposal_id FOR UPDATE;
            checked_at := clock_timestamp();
            IF NOT uvse_mgr_terms_audit(NEW.audit_record_id, proposal.id, proposal.group_id, NULL, NEW.state, proposal.terms_digest)
                OR NEW.resolved_at < proposal.proposed_at OR NEW.resolved_at > checked_at
            THEN
                RAISE EXCEPTION 'Invalid MGR rotation terms outcome evidence' USING ERRCODE = '23514';
            END IF;
            IF NEW.state = 'applied' AND (
                NOT uvse_mgr_terms_seal_matches(proposal.id, NEW.cycle_id, NEW.resolved_at)
                OR NOT EXISTS (SELECT 1 FROM {_CYCLE} WHERE id = NEW.cycle_id AND state = 'enrolling')
                OR NOT uvse_mgr_terms_current_quorum(proposal.id, NEW.resolved_at)
                OR NOT uvse_mgr_terms_current_quorum(proposal.id, checked_at)
                OR EXISTS (
                    SELECT 1 FROM {_RECIPIENT} r
                    WHERE r.program_id = proposal.program_id AND r.rotation_number = proposal.rotation_number
                        AND NOT uvse_mgr_terms_member(r.membership_id, r.identity_id, proposal.group_id, checked_at)
                )
                OR EXISTS (
                    SELECT 1 FROM {_SNAPSHOT} s JOIN {_PARTICIPATION} p ON p.id = s.participation_id
                    WHERE s.cycle_id = NEW.cycle_id AND (s.state <> 'enrolled' OR p.state <> 'approved')
                )
            ) THEN
                RAISE EXCEPTION 'Invalid applied MGR rotation terms evidence' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END
        $$;

        CREATE FUNCTION uvse_mgr_terms_keep_seal() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE anchors uuid[];
        BEGIN
            IF TG_TABLE_NAME = '{_OUTCOME}' THEN
                anchors := ARRAY[NEW.cycle_id];
            ELSIF TG_TABLE_NAME IN ('{_SNAPSHOT}', '{_ROUND}') THEN
                anchors := ARRAY[
                    CASE WHEN TG_OP <> 'DELETE' THEN NEW.cycle_id END,
                    CASE WHEN TG_OP <> 'INSERT' THEN OLD.cycle_id END
                ];
            ELSIF TG_TABLE_NAME = '{_CYCLE}' THEN
                anchors := ARRAY[
                    CASE WHEN TG_OP <> 'DELETE' THEN NEW.id END,
                    CASE WHEN TG_OP <> 'INSERT' THEN OLD.id END
                ];
            ELSIF TG_TABLE_NAME = '{_RECIPIENT}' THEN
                SELECT array_agg(o.cycle_id) INTO anchors FROM {_OUTCOME} o
                JOIN {_PROPOSAL} p ON p.id = o.proposal_id
                WHERE (TG_OP <> 'DELETE' AND p.program_id = NEW.program_id AND p.rotation_number = NEW.rotation_number)
                    OR (TG_OP <> 'INSERT' AND p.program_id = OLD.program_id AND p.rotation_number = OLD.rotation_number);
            ELSE
                SELECT array_agg(s.cycle_id) INTO anchors FROM {_SNAPSHOT} s
                WHERE (TG_OP <> 'DELETE' AND s.participation_id = NEW.id)
                    OR (TG_OP <> 'INSERT' AND s.participation_id = OLD.id);
            END IF;
            IF EXISTS (
                SELECT 1 FROM {_OUTCOME} o
                WHERE o.state = 'applied' AND o.cycle_id = ANY(anchors)
                    AND NOT uvse_mgr_terms_seal_matches(o.proposal_id, o.cycle_id, o.resolved_at)
            ) THEN
                RAISE EXCEPTION 'MGR rotation terms seal no longer matches its exact roster' USING ERRCODE = '23514';
            END IF;
            RETURN NULL;
        END
        $$;
        """)
    for table, proof in (
        (_PROPOSAL, "proposal"),
        (_VOTE, "vote"),
        (_NOTICE, "notice"),
        (_OUTCOME, "outcome"),
    ):
        events = "INSERT OR UPDATE" if table == _NOTICE else "INSERT"
        history_events = "DELETE" if table == _NOTICE else "UPDATE OR DELETE"
        op.execute(
            f"CREATE TRIGGER trg_mgr_terms_proof BEFORE {events} ON {table} "
            f"FOR EACH ROW EXECUTE FUNCTION uvse_mgr_terms_check_{proof}();"
            f"CREATE TRIGGER trg_mgr_terms_history BEFORE {history_events} ON {table} "
            "FOR EACH ROW EXECUTE FUNCTION uvse_mgr_terms_immutable();"
            f"CREATE TRIGGER trg_mgr_terms_no_truncate BEFORE TRUNCATE ON {table} "
            "FOR EACH STATEMENT EXECUTE FUNCTION uvse_mgr_terms_immutable();"
        )

    op.execute(
        f"CREATE CONSTRAINT TRIGGER trg_mgr_terms_final_seal AFTER INSERT ON {_OUTCOME} "
        "DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION uvse_mgr_terms_keep_seal()"
    )
    for table in (_SNAPSHOT, _ROUND, _CYCLE, _RECIPIENT, _PARTICIPATION):
        op.execute(
            f"CREATE CONSTRAINT TRIGGER trg_mgr_terms_final_seal AFTER INSERT OR UPDATE OR DELETE ON {table} "
            "DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION uvse_mgr_terms_keep_seal()"
        )


_ORIGINAL_ENROLLMENT_CYCLE = """                   OR NOT EXISTS (
                       SELECT 1 FROM uvse_finance_contribution_cycle cycle
                       WHERE cycle.id = NEW.terms_cycle_id AND cycle.program_id = NEW.program_id
                         AND cycle.cycle_number = 1
                         AND cycle.program_version = NEW.terms_program_version
                   )
                   OR NOT EXISTS (
                       SELECT 1 FROM uvse_finance_contribution_cycle_participation snapshot
                       WHERE snapshot.cycle_id = NEW.terms_cycle_id
                         AND snapshot.assigned_minor = NEW.assigned_minor
                   )
                   OR EXISTS (
                       SELECT 1 FROM uvse_finance_contribution_cycle_participation snapshot
                       WHERE snapshot.cycle_id = NEW.terms_cycle_id
                         AND snapshot.assigned_minor IS DISTINCT FROM NEW.assigned_minor
                   )
"""
_ORIGINAL_ENROLLMENT_AMOUNT = """                   OR NEW.assigned_minor IS DISTINCT FROM scheme.proposed_target_minor
                   OR NEW.recurrence IS DISTINCT FROM scheme.recurrence
"""
_VERSIONED_ENROLLMENT_CYCLE = """                   OR NOT uvse_mgr_terms_enrollment(
                       NEW.program_id, NEW.rotation_number, NEW.terms_cycle_id,
                       NEW.terms_program_version, NEW.assigned_minor, NEW.recurrence
                   )
"""
_DIGEST_COMMENT = (
    "                   -- Every text value has a restricted representation without spaces.\n"
)


def _rewrite_enrollment_guard(*, versioned: bool) -> None:
    source = op.get_bind().scalar(
        sa.text("SELECT pg_get_functiondef('uvse_guard_mgr_enrollment()'::regprocedure)")
    )
    if not isinstance(source, str):
        raise RuntimeError("Missing MGR enrollment proof guard")
    pairs = (
        (
            _ORIGINAL_ENROLLMENT_CYCLE if versioned else _VERSIONED_ENROLLMENT_CYCLE,
            _VERSIONED_ENROLLMENT_CYCLE if versioned else _ORIGINAL_ENROLLMENT_CYCLE,
        ),
        (
            _ORIGINAL_ENROLLMENT_AMOUNT + _DIGEST_COMMENT if versioned else _DIGEST_COMMENT,
            _DIGEST_COMMENT if versioned else _ORIGINAL_ENROLLMENT_AMOUNT + _DIGEST_COMMENT,
        ),
    )
    for old, new in pairs:
        if source.count(old) != 1:
            raise RuntimeError("Unexpected MGR enrollment proof guard definition")
        source = source.replace(old, new)
    op.execute(sa.text(source))


def _install_enrollment_terms() -> None:
    op.execute(f"""
        CREATE FUNCTION uvse_mgr_terms_enrollment(
            scheme_id uuid, requested_rotation integer, anchor_cycle_id uuid,
            anchor_version integer, amount bigint, cadence text
        ) RETURNS boolean LANGUAGE sql STABLE AS $$
            WITH amendment AS (
                SELECT p.amount_minor, p.recurrence, o.cycle_id
                FROM {_PROPOSAL} p JOIN {_OUTCOME} o ON o.proposal_id = p.id
                WHERE p.program_id = scheme_id AND p.rotation_number <= requested_rotation AND o.state = 'applied'
                ORDER BY p.rotation_number DESC LIMIT 1
            )
            SELECT EXISTS (
                SELECT 1 FROM {_CYCLE} c JOIN {_PROGRAM} p ON p.id = c.program_id
                LEFT JOIN amendment a ON TRUE
                WHERE p.id = scheme_id AND c.id = anchor_cycle_id AND c.program_version = anchor_version
                    AND (
                        (a.cycle_id IS NOT NULL AND a.cycle_id = anchor_cycle_id
                            AND a.amount_minor = amount AND a.recurrence = cadence)
                        OR (a.cycle_id IS NULL AND c.cycle_number = 1
                            AND p.proposed_target_minor = amount AND p.recurrence = cadence
                            AND EXISTS (SELECT 1 FROM {_SNAPSHOT} s WHERE s.cycle_id = c.id)
                            AND NOT EXISTS (
                                SELECT 1 FROM {_SNAPSHOT} s WHERE s.cycle_id = c.id AND s.assigned_minor <> amount
                            ))
                    )
            )
        $$;
        """)
    _rewrite_enrollment_guard(versioned=True)


def downgrade() -> None:
    for table in (_PROPOSAL, _VOTE, _NOTICE, _OUTCOME, _INBOX):
        op.execute(f"LOCK TABLE {table} IN ACCESS EXCLUSIVE MODE")
    if op.get_bind().scalar(
        sa.text(
            f"SELECT EXISTS (SELECT 1 FROM {_PROPOSAL}) OR EXISTS (SELECT 1 FROM {_INBOX} WHERE notice_kind = '{_KIND}')"
        )
    ):
        raise RuntimeError("MGR rotation terms history prevents downgrade")
    expression = _inbox_check()
    previous, operator, terminal = expression[1:-1].rpartition(" OR ")
    if not operator or terminal != f"((notice_kind)::text = '{_KIND}'::text)":
        raise RuntimeError("Unexpected MGR rotation terms notice constraint")
    _replace_inbox_check(previous)
    _rewrite_enrollment_guard(versioned=False)
    op.execute(
        "DROP FUNCTION uvse_mgr_terms_enrollment(uuid, integer, uuid, integer, bigint, text)"
    )
    for table in (_OUTCOME, _SNAPSHOT, _ROUND, _CYCLE, _RECIPIENT, _PARTICIPATION):
        op.execute(f"DROP TRIGGER trg_mgr_terms_final_seal ON {table}")
    op.execute("DROP FUNCTION uvse_mgr_terms_keep_seal()")
    for table, proof in (
        (_OUTCOME, "outcome"),
        (_NOTICE, "notice"),
        (_VOTE, "vote"),
        (_PROPOSAL, "proposal"),
    ):
        op.drop_table(table)
        op.execute(f"DROP FUNCTION uvse_mgr_terms_check_{proof}()")
    op.execute("DROP FUNCTION uvse_mgr_terms_seal_matches(uuid, uuid, timestamptz)")
    op.execute("DROP FUNCTION uvse_mgr_terms_current_quorum(uuid, timestamptz)")
    op.execute("DROP FUNCTION uvse_mgr_terms_seat_voter(uuid, uuid, uuid, uuid, uuid, timestamptz)")
    op.execute("DROP FUNCTION uvse_mgr_terms_audit(uuid, uuid, uuid, uuid, text, text)")
    op.execute("DROP FUNCTION uvse_mgr_terms_member(uuid, uuid, uuid, timestamptz)")
    op.execute("DROP FUNCTION uvse_mgr_terms_immutable()")
