"""Approve Group MGR penalty versions and pin the rate at rotation sealing."""

from collections.abc import Sequence
from datetime import datetime

import sqlalchemy as sa

from alembic import op

revision: str = "0112_group_mgr_penalty_policy"
down_revision: str | None = "0111_goal_withdrawal_exception"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_PROPOSAL = "uvse_finance_group_penalty_policy_proposal"
_VOTE = "uvse_finance_group_penalty_policy_vote"
_POLICY = "uvse_finance_group_penalty_policy_version"
_SNAPSHOT = "uvse_finance_group_penalty_rotation_policy"
_ASSESSMENT = "uvse_finance_group_penalty_assessment"
_ROUND = "uvse_finance_merry_go_round_round"
_RECIPIENT = "uvse_finance_merry_go_round_recipient"
_PROGRAM = "uvse_finance_contribution_program"


def _fk(column: str, table: str, target: str = "id") -> sa.ForeignKeyConstraint:
    return sa.ForeignKeyConstraint([column], [f"{table}.{target}"], ondelete="RESTRICT")


def _member(column: str, name: str) -> sa.ForeignKeyConstraint:
    return sa.ForeignKeyConstraint(
        ["membership_id", column],
        ["uvse_membership.id", "uvse_membership.user_id"],
        name=name,
        ondelete="RESTRICT",
    )


def _check(table: str, name: str, definition: str) -> sa.CheckConstraint:
    return sa.CheckConstraint(definition, name=op.f(f"ck_{table}_{name}"))


def _clock(name: str) -> sa.Column[datetime]:
    return sa.Column(
        name,
        sa.DateTime(timezone=True),
        nullable=False,
        server_default=sa.text("clock_timestamp()"),
    )


def upgrade() -> None:
    op.create_table(
        _PROPOSAL,
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("group_id", sa.Uuid(), nullable=False),
        sa.Column("from_version", sa.Integer(), nullable=False),
        sa.Column("amount_minor", sa.BigInteger(), nullable=False),
        sa.Column("terms_digest", sa.String(64), nullable=False),
        sa.Column("proposer_id", sa.Uuid(), nullable=False),
        sa.Column("membership_id", sa.Uuid(), nullable=False),
        sa.Column("appointment_id", sa.Uuid(), nullable=False),
        sa.Column("audit_record_id", sa.Uuid(), nullable=False),
        _clock("proposed_at"),
        _fk("group_id", "uvse_organization"),
        _fk("appointment_id", "uvse_executive_appointment"),
        _fk("audit_record_id", "uvse_audit_record"),
        _member("proposer_id", "fk_penalty_policy_proposer_membership"),
        _check(_PROPOSAL, "prior_version", "from_version >= 1"),
        _check(_PROPOSAL, "amount", "amount_minor BETWEEN 1 AND 9000000000000000"),
        _check(_PROPOSAL, "digest", "terms_digest ~ '^[a-f0-9]{64}$'"),
        sa.UniqueConstraint("audit_record_id", name="uq_penalty_policy_proposal_audit"),
    )
    op.create_table(
        _VOTE,
        sa.Column("proposal_id", sa.Uuid(), primary_key=True),
        sa.Column("office", sa.String(24), primary_key=True),
        sa.Column("voter_id", sa.Uuid(), nullable=False),
        sa.Column("membership_id", sa.Uuid(), nullable=False),
        sa.Column("person_key", sa.Uuid(), nullable=False),
        sa.Column("appointment_id", sa.Uuid(), nullable=False),
        sa.Column("audit_record_id", sa.Uuid(), nullable=False),
        _clock("approved_at"),
        _fk("proposal_id", _PROPOSAL),
        _fk("appointment_id", "uvse_executive_appointment"),
        _fk("audit_record_id", "uvse_audit_record"),
        _member("voter_id", "fk_penalty_policy_voter_membership"),
        _check(_VOTE, "office", "office IN ('chairperson','secretary','treasurer')"),
        sa.UniqueConstraint("proposal_id", "voter_id", name="uq_penalty_policy_voter"),
        sa.UniqueConstraint("proposal_id", "person_key", name="uq_penalty_policy_person"),
        sa.UniqueConstraint("audit_record_id", name="uq_penalty_policy_vote_audit"),
    )
    op.create_table(
        _POLICY,
        sa.Column("proposal_id", sa.Uuid(), primary_key=True),
        sa.Column("group_id", sa.Uuid(), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("audit_record_id", sa.Uuid(), nullable=False),
        _clock("published_at"),
        _fk("proposal_id", _PROPOSAL),
        _fk("group_id", "uvse_organization"),
        _fk("audit_record_id", "uvse_audit_record"),
        _check(_POLICY, "version", "version >= 2"),
        sa.UniqueConstraint("group_id", "version", name="uq_penalty_policy_group_version"),
        sa.UniqueConstraint("audit_record_id", name="uq_penalty_policy_version_audit"),
    )
    op.create_table(
        _SNAPSHOT,
        sa.Column("program_id", sa.Uuid(), primary_key=True),
        sa.Column("rotation_number", sa.Integer(), primary_key=True),
        sa.Column("first_round_id", sa.Uuid(), nullable=False),
        sa.Column("policy_proposal_id", sa.Uuid()),
        sa.Column("sealed_at", sa.DateTime(timezone=True), nullable=False),
        _fk("program_id", _PROGRAM),
        sa.ForeignKeyConstraint(
            ["first_round_id"],
            [f"{_ROUND}.id"],
            ondelete="RESTRICT",
            deferrable=True,
            initially="DEFERRED",
        ),
        _fk("policy_proposal_id", _POLICY, "proposal_id"),
        _check(_SNAPSHOT, "rotation", "rotation_number > 0"),
        sa.UniqueConstraint("first_round_id", name="uq_penalty_policy_rotation_round"),
    )
    _proof_functions()
    _seal_and_assessment()
    for table in (_PROPOSAL, _VOTE, _POLICY, _SNAPSHOT):
        op.execute(
            f"CREATE TRIGGER trg_mgr_penalty_policy_immutable BEFORE UPDATE OR DELETE ON {table} "
            "FOR EACH ROW EXECUTE FUNCTION uvse_group_penalty_history()"
        )
        op.execute(
            f"CREATE TRIGGER trg_mgr_penalty_policy_no_truncate BEFORE TRUNCATE ON {table} "
            "FOR EACH STATEMENT EXECUTE FUNCTION uvse_group_penalty_history()"
        )


def _proof_functions() -> None:
    op.execute(
        f"""
        CREATE FUNCTION uvse_group_mgr_penalty_policy_lock_key(group_ref uuid)
        RETURNS bigint LANGUAGE sql IMMUTABLE STRICT AS $$
            SELECT hashtextextended('finance:mgr-penalty-policy:' || group_ref, 0)
        $$;

        CREATE FUNCTION uvse_lock_group_mgr_penalty_policy(group_ref uuid)
        RETURNS void LANGUAGE sql AS $$
            SELECT pg_advisory_xact_lock(uvse_group_mgr_penalty_policy_lock_key(group_ref))
        $$;

        CREATE FUNCTION uvse_try_lock_group_mgr_penalty_policy(group_ref uuid)
        RETURNS boolean LANGUAGE sql AS $$
            SELECT pg_try_advisory_xact_lock(uvse_group_mgr_penalty_policy_lock_key(group_ref))
        $$;

        CREATE FUNCTION uvse_mgr_penalty_group_current(group_ref uuid)
        RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT EXISTS (
                SELECT 1 FROM uvse_organization group_row
                JOIN uvse_organization cbo ON cbo.id = group_row.parent_id
                JOIN uvse_organization branch ON branch.id = cbo.parent_id
                JOIN uvse_organization foundation ON foundation.id = branch.parent_id
                WHERE group_row.id = group_ref AND group_row.kind = 'group' AND group_row.state = 'active'
                    AND cbo.kind = 'cbo' AND cbo.state = 'active'
                    AND branch.kind = 'branch' AND branch.state = 'active'
                    AND foundation.kind = 'foundation' AND foundation.state = 'active'
            )
        $$;

        CREATE FUNCTION uvse_mgr_penalty_policy_audit(
            proposal {_PROPOSAL}, audit_ref uuid, actor_ref uuid, event_name text, checked_version integer
        ) RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT EXISTS (
                SELECT 1 FROM uvse_audit_record a
                WHERE a.id = audit_ref AND a.actor_type = 'user' AND a.actor_id = actor_ref
                    AND a.resource_type = 'finance_group_penalty_policy_proposal'
                    AND a.resource_id = proposal.id AND a.scope_id = proposal.group_id
                    AND a.action = 'finance.contribution.mgr.penalty_policy.' || event_name
                    AND a.outcome = 'success'
                    AND a.details ->> 'terms_sha256' = 'sha256:' || proposal.terms_digest
                    AND a.details -> 'amount_minor' = to_jsonb(proposal.amount_minor)
                    AND a.details -> 'version' = to_jsonb(checked_version)
            )
        $$;

        CREATE FUNCTION uvse_mgr_penalty_policy_proposer_current(proposal {_PROPOSAL}, checked_at timestamptz)
        RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT uvse_mgr_penalty_group_current(proposal.group_id) AND EXISTS (
                SELECT 1 FROM uvse_executive_appointment seat
                WHERE seat.id = proposal.appointment_id AND seat.organization_id = proposal.group_id
                    AND seat.organization_kind = 'group' AND seat.membership_id = proposal.membership_id
                    AND seat.member_user_id = proposal.proposer_id AND seat.state = 'active'
                    AND seat.appointed_at <= checked_at AND seat.revoked_at IS NULL
                    AND uvse_finance_group_member_current(
                        seat.membership_id, seat.member_user_id, proposal.group_id, checked_at
                    )
            )
        $$;

        CREATE FUNCTION uvse_mgr_penalty_policy_vote_current(
            proposal {_PROPOSAL}, ballot {_VOTE}, checked_at timestamptz
        ) RETURNS boolean LANGUAGE plpgsql STABLE AS $$
        BEGIN
            RETURN ballot.person_key = uvse_finance_group_person_key(ballot.voter_id)
                AND NOT uvse_finance_group_same_person(proposal.proposer_id, ballot.voter_id)
                AND uvse_finance_group_member_current(ballot.membership_id, ballot.voter_id, proposal.group_id, checked_at)
                AND EXISTS (
                    SELECT 1 FROM uvse_executive_appointment seat
                    WHERE seat.id = ballot.appointment_id AND seat.organization_id = proposal.group_id
                        AND seat.organization_kind = 'group' AND seat.office = ballot.office
                        AND seat.state = 'active' AND seat.revoked_at IS NULL AND seat.appointed_at <= checked_at
                        AND uvse_finance_group_member_current(
                            seat.membership_id, seat.member_user_id, proposal.group_id, checked_at
                        )
                        AND (
                            (seat.member_user_id = ballot.voter_id AND seat.membership_id = ballot.membership_id)
                            OR (uvse_finance_group_same_person(seat.member_user_id, proposal.proposer_id)
                                AND NOT uvse_finance_group_has_other_seat(
                                    ballot.voter_id, proposal.group_id, seat.id, checked_at
                                ))
                        )
                );
        END;
        $$;

        CREATE FUNCTION uvse_guard_mgr_penalty_policy_proposal() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            NEW.proposed_at := clock_timestamp();
            IF NOT uvse_mgr_penalty_policy_proposer_current(NEW, NEW.proposed_at)
                OR NEW.from_version <> COALESCE((SELECT max(version) FROM {_POLICY} WHERE group_id = NEW.group_id), 1)
                OR NEW.terms_digest <> encode(sha256(convert_to(replace(json_build_array(
                    'uvse-mgr-group-penalty-policy-v1', NEW.group_id, NEW.from_version, NEW.amount_minor, 'KES'
                )::text, ' ', ''), 'UTF8')), 'hex')
                OR NOT uvse_mgr_penalty_policy_audit(NEW, NEW.audit_record_id, NEW.proposer_id, 'proposed', NEW.from_version)
            THEN
                RAISE EXCEPTION 'Invalid Group penalty policy proposal evidence' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;

        CREATE FUNCTION uvse_guard_mgr_penalty_policy_vote() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE
            proposal {_PROPOSAL};
        BEGIN
            SELECT * INTO STRICT proposal FROM {_PROPOSAL} WHERE id = NEW.proposal_id FOR UPDATE;
            NEW.approved_at := clock_timestamp();
            IF proposal.proposed_at > NEW.approved_at
                OR NOT uvse_mgr_penalty_policy_proposer_current(proposal, NEW.approved_at)
                OR proposal.from_version <> COALESCE((SELECT max(version) FROM {_POLICY} WHERE group_id = proposal.group_id), 1)
                OR NOT uvse_mgr_penalty_policy_vote_current(proposal, NEW, NEW.approved_at)
                OR NOT uvse_mgr_penalty_policy_audit(proposal, NEW.audit_record_id, NEW.voter_id, 'approved', proposal.from_version)
                OR EXISTS (
                    SELECT 1 FROM {_VOTE} ballot WHERE ballot.proposal_id = proposal.id
                        AND (uvse_finance_group_same_person(ballot.voter_id, NEW.voter_id)
                            OR NOT uvse_mgr_penalty_policy_vote_current(proposal, ballot, NEW.approved_at))
                )
            THEN
                RAISE EXCEPTION 'Invalid Group penalty policy vote evidence' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;

        CREATE FUNCTION uvse_guard_mgr_penalty_policy_publish() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE
            proposal {_PROPOSAL};
        BEGIN
            SELECT * INTO STRICT proposal FROM {_PROPOSAL} WHERE id = NEW.proposal_id FOR UPDATE;
            IF NOT uvse_try_lock_group_mgr_penalty_policy(proposal.group_id) THEN
                RAISE EXCEPTION 'Group penalty policy is busy' USING ERRCODE = '55P03';
            END IF;
            NEW.published_at := clock_timestamp();
            IF NEW.group_id <> proposal.group_id OR NEW.version - 1 <> proposal.from_version
                OR proposal.from_version <> COALESCE((SELECT max(version) FROM {_POLICY} WHERE group_id = proposal.group_id), 1)
                OR NOT uvse_mgr_penalty_policy_proposer_current(proposal, NEW.published_at)
                OR (SELECT count(*) FROM {_VOTE} WHERE proposal_id = proposal.id) <> 3
                OR EXISTS (
                    SELECT 1 FROM {_VOTE} ballot WHERE ballot.proposal_id = proposal.id
                        AND (ballot.approved_at > NEW.published_at
                            OR NOT uvse_mgr_penalty_policy_vote_current(proposal, ballot, NEW.published_at))
                ) OR EXISTS (
                    SELECT 1 FROM {_VOTE} a JOIN {_VOTE} b ON a.proposal_id = b.proposal_id AND a.office < b.office
                    WHERE a.proposal_id = proposal.id AND uvse_finance_group_same_person(a.voter_id, b.voter_id)
                ) OR NOT EXISTS (
                    SELECT 1 FROM {_VOTE} ballot WHERE ballot.proposal_id = proposal.id
                        AND uvse_mgr_penalty_policy_audit(proposal, NEW.audit_record_id, ballot.voter_id, 'published', NEW.version)
                )
            THEN
                RAISE EXCEPTION 'Invalid Group penalty policy publication evidence' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;
        """
    )
    for table, stage in ((_PROPOSAL, "proposal"), (_VOTE, "vote"), (_POLICY, "publish")):
        op.execute(
            f"CREATE TRIGGER trg_mgr_penalty_policy_proof BEFORE INSERT ON {table} "
            f"FOR EACH ROW EXECUTE FUNCTION uvse_guard_mgr_penalty_policy_{stage}()"
        )


def _seal_and_assessment() -> None:
    op.execute(
        f"""
        CREATE FUNCTION uvse_guard_mgr_penalty_rotation_snapshot() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF pg_trigger_depth() <> 2 THEN
                RAISE EXCEPTION 'Penalty policy snapshot requires a new sealed rotation' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE TRIGGER trg_mgr_penalty_snapshot_proof BEFORE INSERT ON {_SNAPSHOT}
            FOR EACH ROW EXECUTE FUNCTION uvse_guard_mgr_penalty_rotation_snapshot();

        CREATE FUNCTION uvse_seal_mgr_penalty_policy() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE
            group_ref uuid;
            rotation integer;
            policy_ref uuid;
            publication_time timestamptz;
        BEGIN
            SELECT p.scope_organization_id, recipient.rotation_number INTO group_ref, rotation
            FROM {_PROGRAM} p
                JOIN {_RECIPIENT} recipient ON recipient.program_id = p.id
            WHERE p.id = NEW.program_id AND p.program_type = 'merry_go_round'
                AND recipient.id = NEW.recipient_id
            FOR UPDATE OF p;
            IF NOT FOUND THEN
                RETURN NEW;
            END IF;
            PERFORM uvse_lock_group_mgr_penalty_policy(group_ref);
            -- Earlier cancelled rounds still prove the rotation opened, even before this migration.
            IF EXISTS (
                SELECT 1 FROM {_ROUND} earlier
                JOIN {_RECIPIENT} assigned ON assigned.program_id = earlier.program_id
                    AND assigned.id = earlier.recipient_id
                WHERE earlier.program_id = NEW.program_id AND assigned.rotation_number = rotation
            ) THEN
                RETURN NEW;
            END IF;
            SELECT policy.proposal_id, policy.published_at INTO policy_ref, publication_time
            FROM {_POLICY} policy WHERE policy.group_id = group_ref
            ORDER BY policy.version DESC LIMIT 1;
            INSERT INTO {_SNAPSHOT} (program_id, rotation_number, first_round_id, policy_proposal_id, sealed_at)
            VALUES (NEW.program_id, rotation, NEW.id, policy_ref,
                GREATEST(clock_timestamp(), publication_time));
            RETURN NEW;
        END;
        $$;
        -- BEFORE INSERT sees earlier turns even when one statement inserts multiple turns.
        CREATE TRIGGER trg_seal_mgr_penalty_policy BEFORE INSERT ON {_ROUND}
            FOR EACH ROW EXECUTE FUNCTION uvse_seal_mgr_penalty_policy();

        CREATE FUNCTION uvse_mgr_penalty_for_cycle(cycle_ref uuid, group_ref uuid)
        RETURNS TABLE (policy_version integer, amount_minor bigint) LANGUAGE sql STABLE AS $$
            SELECT COALESCE(terms.version, 1), COALESCE(terms.amount_minor, 10000)
            FROM (SELECT 1) fallback LEFT JOIN LATERAL (
                SELECT policy.version, proposal.amount_minor
                FROM {_ROUND} round_row
                JOIN {_RECIPIENT} recipient ON recipient.program_id = round_row.program_id
                    AND recipient.id = round_row.recipient_id
                JOIN {_SNAPSHOT} snapshot ON snapshot.program_id = recipient.program_id
                    AND snapshot.rotation_number = recipient.rotation_number
                JOIN {_POLICY} policy ON policy.proposal_id = snapshot.policy_proposal_id
                    AND policy.group_id = group_ref
                JOIN {_PROPOSAL} proposal ON proposal.id = policy.proposal_id
                WHERE round_row.cycle_id = cycle_ref
            ) terms ON true
        $$;

        CREATE FUNCTION uvse_guard_mgr_penalty_assessment_policy() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF NOT EXISTS (
                SELECT 1 FROM uvse_finance_contribution_cycle_participation participation
                JOIN uvse_finance_contribution_cycle cycle ON cycle.id = participation.cycle_id
                JOIN {_PROGRAM} program ON program.id = cycle.program_id
                JOIN LATERAL uvse_mgr_penalty_for_cycle(cycle.id, NEW.group_id) terms ON true
                WHERE participation.id = NEW.cycle_participation_id
                    AND program.scope_organization_id = NEW.group_id AND program.program_type = 'merry_go_round'
                    AND terms.policy_version = NEW.policy_version AND terms.amount_minor = NEW.amount_minor
            ) THEN
                RAISE EXCEPTION 'Assessment must use the sealed Group penalty policy' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE TRIGGER trg_mgr_penalty_assessment_policy BEFORE INSERT ON {_ASSESSMENT}
            FOR EACH ROW EXECUTE FUNCTION uvse_guard_mgr_penalty_assessment_policy();
        """
    )


def downgrade() -> None:
    op.execute(
        f"LOCK TABLE {_ROUND}, {_ASSESSMENT}, {_PROPOSAL}, {_VOTE}, {_POLICY}, {_SNAPSHOT} IN ACCESS EXCLUSIVE MODE"
    )
    if op.get_bind().scalar(
        sa.text(f"SELECT EXISTS (SELECT 1 FROM {_PROPOSAL}) OR EXISTS (SELECT 1 FROM {_SNAPSHOT})")
    ):
        raise RuntimeError("Group penalty policy decisions and sealed rotations must be retained")
    op.execute(f"DROP TRIGGER trg_seal_mgr_penalty_policy ON {_ROUND}")
    op.execute(f"DROP TRIGGER trg_mgr_penalty_assessment_policy ON {_ASSESSMENT}")
    op.execute("DROP FUNCTION uvse_guard_mgr_penalty_assessment_policy()")
    op.execute("DROP FUNCTION uvse_mgr_penalty_for_cycle(uuid, uuid)")
    op.execute("DROP FUNCTION uvse_seal_mgr_penalty_policy()")
    op.execute(f"DROP TRIGGER trg_mgr_penalty_snapshot_proof ON {_SNAPSHOT}")
    op.execute("DROP FUNCTION uvse_guard_mgr_penalty_rotation_snapshot()")
    for table, stage in ((_PROPOSAL, "proposal"), (_VOTE, "vote"), (_POLICY, "publish")):
        op.execute(f"DROP TRIGGER trg_mgr_penalty_policy_proof ON {table}")
        op.execute(f"DROP FUNCTION uvse_guard_mgr_penalty_policy_{stage}()")
    op.execute(
        f"DROP FUNCTION uvse_mgr_penalty_policy_audit({_PROPOSAL}, uuid, uuid, text, integer)"
    )
    op.execute(f"DROP FUNCTION uvse_mgr_penalty_policy_proposer_current({_PROPOSAL}, timestamptz)")
    op.execute(
        f"DROP FUNCTION uvse_mgr_penalty_policy_vote_current({_PROPOSAL}, {_VOTE}, timestamptz)"
    )
    op.execute("DROP FUNCTION uvse_mgr_penalty_group_current(uuid)")
    op.execute("DROP FUNCTION uvse_try_lock_group_mgr_penalty_policy(uuid)")
    op.execute("DROP FUNCTION uvse_lock_group_mgr_penalty_policy(uuid)")
    op.execute("DROP FUNCTION uvse_group_mgr_penalty_policy_lock_key(uuid)")
    for table in (_SNAPSHOT, _POLICY, _VOTE, _PROPOSAL):
        op.drop_table(table)
