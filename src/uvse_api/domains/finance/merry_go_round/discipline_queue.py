"""Minimal Group and CBO work queues scoped to authority in the query snapshot."""

from dataclasses import dataclass
from uuid import UUID

from sqlalchemy import text
from sqlalchemy.orm import Session

from uvse_api.domains.iam.contracts import Audience, AuthenticatedActor

_OPEN = """
    WITH checked AS MATERIALIZED (SELECT clock_timestamp() AS at)
    SELECT case_row.id, case_row.program_id, case_row.group_id, case_row.rotation_number
    FROM uvse_finance_mgr_discipline_case case_row
    JOIN uvse_finance_mgr_discipline_notice notice ON notice.case_id = case_row.id
    JOIN uvse_organization group_row ON group_row.id = case_row.group_id
        AND group_row.parent_id = case_row.cbo_id
    CROSS JOIN checked
    JOIN uvse_session login ON login.id = :login_id AND login.user_id = :actor_id
    JOIN uvse_identity account ON account.id = login.user_id
    WHERE login.audience = :audience AND login.purpose = 'business'
        AND login.credential_generation = :generation AND login.revoked_at IS NULL
        AND login.expires_at > checked.at AND login.security_version = account.security_version
        AND account.status = 'active'
        AND uvse_mgr_penalty_group_current(case_row.group_id)
        AND uvse_finance_group_member_current(case_row.membership_id, case_row.member_id, case_row.group_id, checked.at)
        AND NOT uvse_finance_group_same_person(case_row.member_id, account.id)
        AND notice.observed_at IS NOT NULL AND uvse_mgr_discipline_inbox_intact(case_row, notice)
        AND (uvse_mgr_discipline_grace(notice.observed_at) <= checked.at
            OR EXISTS (SELECT 1 FROM uvse_finance_mgr_discipline_response response WHERE response.case_id = case_row.id))
        AND NOT EXISTS (SELECT 1 FROM uvse_finance_mgr_discipline_decision decision WHERE decision.case_id = case_row.id)
        AND NOT EXISTS (SELECT 1 FROM uvse_finance_mgr_discipline_vote refused WHERE refused.case_id = case_row.id AND NOT refused.approved)
"""

_GROUP = """
        AND case_row.group_id = :org_id AND login.membership_id = :scope_record_id
        AND uvse_finance_group_member_current(login.membership_id, account.id, case_row.group_id, checked.at)
        AND NOT EXISTS (
            SELECT 1 FROM uvse_finance_mgr_discipline_vote ballot WHERE ballot.case_id = case_row.id
                AND uvse_finance_group_same_person(ballot.voter_id, account.id)
        )
        AND 3 = (
            SELECT count(*) FROM uvse_executive_appointment seat
            WHERE seat.organization_id = case_row.group_id AND seat.organization_kind = 'group'
                AND seat.office IN ('chairperson','secretary','treasurer')
                AND seat.state = 'active' AND seat.revoked_at IS NULL AND seat.appointed_at <= checked.at
                AND uvse_finance_group_member_current(seat.membership_id, seat.member_user_id, case_row.group_id, checked.at)
        )
        AND EXISTS (
            SELECT 1 FROM uvse_executive_appointment seat
            WHERE seat.organization_id = case_row.group_id AND seat.organization_kind = 'group'
                AND seat.office IN ('chairperson','secretary','treasurer')
                AND seat.state = 'active' AND seat.revoked_at IS NULL AND seat.appointed_at <= checked.at
                AND uvse_finance_group_member_current(seat.membership_id, seat.member_user_id, case_row.group_id, checked.at)
                AND (
                    (seat.member_user_id = account.id AND seat.membership_id = login.membership_id)
                    OR (uvse_finance_group_same_person(seat.member_user_id, case_row.member_id)
                        AND NOT uvse_finance_group_has_other_seat(account.id, case_row.group_id, seat.id, checked.at))
                )
                AND NOT EXISTS (
                    SELECT 1 FROM uvse_finance_mgr_discipline_vote ballot
                    WHERE ballot.case_id = case_row.id AND ballot.office = seat.office
                )
        )
"""

_CBO = """
        AND case_row.cbo_id = :org_id AND login.assignment_id = :scope_record_id
        AND EXISTS (
            SELECT 1 FROM uvse_admin_assignment assignment
            WHERE assignment.id = login.assignment_id AND assignment.user_id = account.id
                AND assignment.organization_id = case_row.cbo_id
                AND assignment.scope_kind = 'cbo' AND assignment.role = 'cbo_admin'
                AND assignment.state = 'active' AND assignment.revoked_at IS NULL
                AND assignment.starts_at <= checked.at
                AND (assignment.expires_at IS NULL OR assignment.expires_at > checked.at)
        )
        AND 3 = (
            SELECT count(*) FROM uvse_finance_mgr_discipline_vote ballot
            WHERE ballot.case_id = case_row.id AND ballot.approved
                AND uvse_mgr_discipline_vote_current(case_row, ballot, checked.at)
                AND NOT uvse_finance_group_same_person(ballot.voter_id, account.id)
                AND NOT EXISTS (
                    SELECT 1 FROM uvse_finance_mgr_discipline_vote peer
                    WHERE peer.case_id = case_row.id AND peer.office <> ballot.office
                        AND uvse_finance_group_same_person(peer.voter_id, ballot.voter_id)
                )
        )
"""

_PAGE = """
        AND (CAST(:after AS uuid) IS NULL OR case_row.id > :after)
    ORDER BY case_row.id
    LIMIT :limit
"""


@dataclass(frozen=True, slots=True)
class DisciplineCaseReference:
    case_id: UUID
    program_id: UUID
    group_id: UUID
    rotation_number: int


def discipline_review_queue(
    session: Session,
    *,
    actor: AuthenticatedActor,
    organization_id: UUID,
    scope_record_id: UUID,
    after: UUID | None,
    limit: int,
) -> tuple[DisciplineCaseReference, ...]:
    predicate = _GROUP if actor.audience is Audience.CLIENT else _CBO
    rows = session.execute(
        text(_OPEN + predicate + _PAGE),
        {
            "login_id": actor.session_id,
            "actor_id": actor.user_id,
            "audience": actor.audience.value,
            "generation": actor.credential_generation,
            "org_id": organization_id,
            "scope_record_id": scope_record_id,
            "after": after,
            "limit": limit,
        },
    )
    return tuple(DisciplineCaseReference(*row) for row in rows)
