"""Append a replacement ballot only when a prior MGR affirmative vote is stale."""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0125_mgr_ballot_supersession"
down_revision: str | None = "0124_grow_contribution_schedule"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_CASE = "uvse_finance_mgr_discipline_case"
_NOTICE = "uvse_finance_mgr_discipline_notice"
_RESPONSE = "uvse_finance_mgr_discipline_response"
_VOTE = "uvse_finance_mgr_discipline_vote"
_DECISION = "uvse_finance_mgr_discipline_decision"
_CURRENT = "uvse_mgr_discipline_current_votes"
_FENCE = "uvse_finance_mgr_discipline_fence_order"
_AUDIT = "finance.contribution.mgr.discipline"
_TRIGGER = "trg_mgr_discipline_governance"


def upgrade() -> None:
    op.add_column(_VOTE, sa.Column("supersedes_audit_id", sa.Uuid()))
    op.drop_constraint(op.f(f"pk_{_VOTE}"), _VOTE, type_="primary")
    op.create_primary_key(op.f(f"pk_{_VOTE}"), _VOTE, ["audit_id"])
    for constraint in (
        "uq_mgr_discipline_vote_audit",
        "uq_mgr_discipline_voter",
        "uq_mgr_discipline_person",
    ):
        op.drop_constraint(constraint, _VOTE, type_="unique")
    op.create_unique_constraint(
        "uq_mgr_discipline_ballot_office", _VOTE, ["case_id", "office", "audit_id"]
    )
    op.create_unique_constraint(
        "uq_mgr_discipline_ballot_successor", _VOTE, ["supersedes_audit_id"]
    )
    op.create_foreign_key(
        "fk_mgr_discipline_superseded_ballot",
        _VOTE,
        _VOTE,
        ["case_id", "office", "supersedes_audit_id"],
        ["case_id", "office", "audit_id"],
        ondelete="RESTRICT",
    )
    op.create_check_constraint(
        "not_self_superseded", _VOTE, "supersedes_audit_id IS DISTINCT FROM audit_id"
    )
    op.create_index(
        "uq_mgr_discipline_first_ballot",
        _VOTE,
        ["case_id", "office"],
        unique=True,
        postgresql_where=sa.text("supersedes_audit_id IS NULL"),
    )
    _current_ballots()
    _governance()
    _replace_governance_trigger("uvse_guard_mgr_discipline_current_governance")


def _current_ballots() -> None:
    op.execute(f"""
        CREATE FUNCTION {_CURRENT}(case_ref uuid) RETURNS SETOF {_VOTE} LANGUAGE sql STABLE AS $$
            SELECT ballot.* FROM {_VOTE} ballot
            WHERE ballot.case_id = case_ref AND NOT EXISTS (
                SELECT 1 FROM {_VOTE} successor WHERE successor.supersedes_audit_id = ballot.audit_id
            )
        $$;

        CREATE FUNCTION uvse_mgr_discipline_office_open(
            case_row {_CASE}, office_name text, voter_ref uuid, checked_at timestamptz
        ) RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT NOT EXISTS (
                SELECT 1 FROM {_CURRENT}(case_row.id) ballot
                WHERE ballot.case_id = case_row.id AND ballot.office = office_name
                    AND (
                        NOT ballot.approved
                        OR (
                            uvse_mgr_discipline_vote_current(case_row, ballot, checked_at) IS TRUE
                            AND NOT EXISTS (
                                SELECT 1 FROM {_CURRENT}(case_row.id) peer
                                WHERE peer.case_id = case_row.id AND peer.office <> ballot.office
                                    AND uvse_mgr_discipline_vote_current(case_row, peer, checked_at) IS TRUE
                                    AND uvse_finance_group_same_person(peer.voter_id, ballot.voter_id)
                            )
                        )
                    )
            )
            AND NOT EXISTS (
                SELECT 1 FROM {_CURRENT}(case_row.id) peer
                WHERE peer.case_id = case_row.id AND peer.office <> office_name
                    AND uvse_mgr_discipline_vote_current(case_row, peer, checked_at) IS TRUE
                    AND uvse_finance_group_same_person(peer.voter_id, voter_ref)
            )
        $$;

        CREATE FUNCTION uvse_mgr_discipline_reviewer_independent(case_row {_CASE}, reviewer_ref uuid)
        RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT NOT uvse_finance_group_same_person(case_row.member_id, reviewer_ref)
                AND NOT EXISTS (
                    SELECT 1 FROM {_VOTE} ballot WHERE ballot.case_id = case_row.id
                        AND uvse_finance_group_same_person(ballot.voter_id, reviewer_ref)
                )
        $$;
    """)


def _governance() -> None:
    op.execute(f"""
        CREATE FUNCTION uvse_guard_mgr_discipline_current_governance() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE case_row {_CASE}; notice {_NOTICE}; checked_at timestamptz;
                action text; actor_ref uuid; incumbent_ref uuid;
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
            IF checked_at < uvse_mgr_discipline_grace(notice.observed_at)
                AND NOT EXISTS (SELECT 1 FROM {_RESPONSE} WHERE case_id = case_row.id)
            THEN
                RAISE EXCEPTION 'MGR discipline response window is open' USING ERRCODE = '23514';
            END IF;

            IF TG_TABLE_NAME = '{_VOTE}' THEN
                SELECT ballot.audit_id INTO incumbent_ref FROM {_CURRENT}(case_row.id) ballot
                WHERE ballot.case_id = case_row.id AND ballot.office = NEW.office;
                NEW.voted_at := checked_at;
                action := CASE WHEN NEW.approved THEN '{_AUDIT}.group_approved' ELSE '{_AUDIT}.group_refused' END;
                actor_ref := NEW.voter_id;
                IF NEW.supersedes_audit_id IS DISTINCT FROM incumbent_ref
                    OR uvse_mgr_discipline_vote_current(case_row, NEW, checked_at) IS NOT TRUE
                    OR uvse_mgr_discipline_office_open(case_row, NEW.office, NEW.voter_id, checked_at) IS NOT TRUE
                    OR 3 <> (
                        SELECT count(*) FROM uvse_executive_appointment seat
                        WHERE seat.organization_id = case_row.group_id AND seat.organization_kind = 'group'
                            AND seat.office IN ('chairperson','secretary','treasurer')
                            AND seat.state = 'active' AND seat.revoked_at IS NULL AND seat.appointed_at <= checked_at
                            AND uvse_finance_group_member_current(seat.membership_id, seat.member_user_id, case_row.group_id, checked_at)
                    )
                THEN
                    RAISE EXCEPTION 'MGR discipline current Group ballot proof missing' USING ERRCODE = '23514';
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
                IF uvse_mgr_discipline_reviewer_independent(case_row, NEW.reviewer_id) IS NOT TRUE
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
                        SELECT count(*) FROM {_CURRENT}(case_row.id) ballot WHERE ballot.case_id = case_row.id AND ballot.approved
                            AND uvse_mgr_discipline_vote_current(case_row, ballot, checked_at)
                            AND NOT EXISTS (
                                SELECT 1 FROM {_CURRENT}(case_row.id) peer
                                WHERE peer.case_id = case_row.id AND peer.office <> ballot.office
                                    AND uvse_finance_group_same_person(peer.voter_id, ballot.voter_id)
                            )
                    )
                THEN
                    RAISE EXCEPTION 'MGR discipline CBO and unanimous Group proof missing' USING ERRCODE = '23514';
                END IF;
            END IF;

            IF NOT uvse_mgr_discipline_audit(case_row, NEW.audit_id, actor_ref, action) THEN
                RAISE EXCEPTION 'MGR discipline audit proof missing' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END
        $$;
    """)


def _replace_governance_trigger(function_name: str) -> None:
    for table in (_VOTE, _DECISION):
        op.execute(f"DROP TRIGGER {_TRIGGER} ON {table}")
        op.execute(
            f"CREATE TRIGGER {_TRIGGER} BEFORE INSERT ON {table} "
            f"FOR EACH ROW EXECUTE FUNCTION {function_name}()"
        )


def downgrade() -> None:
    op.execute(f"LOCK TABLE {_VOTE} IN ACCESS EXCLUSIVE MODE")
    connection = op.get_bind()
    if connection.scalar(
        sa.text(f"SELECT EXISTS (SELECT 1 FROM {_VOTE} WHERE supersedes_audit_id IS NOT NULL)")
    ):
        raise RuntimeError("MGR discipline superseded ballot history prevents downgrade")
    if connection.scalar(
        sa.text(f"""
        SELECT EXISTS (
            SELECT 1 FROM {_VOTE}
            WHERE supersedes_audit_id IS NULL
            GROUP BY case_id, voter_id
            HAVING count(*) > 1
        ) OR EXISTS (
            SELECT 1 FROM {_VOTE}
            WHERE supersedes_audit_id IS NULL
            GROUP BY case_id, person_key
            HAVING count(*) > 1
        )
    """)
    ):
        raise RuntimeError(
            "MGR discipline initial ballot history has duplicate voter or person keys and prevents downgrade"
        )
    _replace_governance_trigger("uvse_guard_mgr_discipline_governance")
    op.execute("DROP FUNCTION uvse_guard_mgr_discipline_current_governance()")
    op.execute(f"DROP FUNCTION uvse_mgr_discipline_reviewer_independent({_CASE}, uuid)")
    op.execute(f"DROP FUNCTION uvse_mgr_discipline_office_open({_CASE}, text, uuid, timestamptz)")
    op.execute(f"DROP FUNCTION {_CURRENT}(uuid)")
    op.drop_index("uq_mgr_discipline_first_ballot", table_name=_VOTE)
    op.drop_constraint(op.f(f"ck_{_VOTE}_not_self_superseded"), _VOTE, type_="check")
    op.drop_constraint("fk_mgr_discipline_superseded_ballot", _VOTE, type_="foreignkey")
    op.drop_constraint("uq_mgr_discipline_ballot_successor", _VOTE, type_="unique")
    op.drop_constraint("uq_mgr_discipline_ballot_office", _VOTE, type_="unique")
    op.drop_constraint(op.f(f"pk_{_VOTE}"), _VOTE, type_="primary")
    op.create_primary_key(op.f(f"pk_{_VOTE}"), _VOTE, ["case_id", "office"])
    op.create_unique_constraint("uq_mgr_discipline_vote_audit", _VOTE, ["audit_id"])
    op.create_unique_constraint("uq_mgr_discipline_voter", _VOTE, ["case_id", "voter_id"])
    op.create_unique_constraint("uq_mgr_discipline_person", _VOTE, ["case_id", "person_key"])
    op.drop_column(_VOTE, "supersedes_audit_id")
