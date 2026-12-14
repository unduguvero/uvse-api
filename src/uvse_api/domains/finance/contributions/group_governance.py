"""Independent executive-seat approvals for scoped Group governance."""

from collections.abc import Collection
from dataclasses import dataclass
from typing import Protocol
from uuid import UUID

from uvse_api.domains.organizations.contracts import ExecutiveAppointmentSnapshot


class GroupGovernancePersonAuthority(Protocol):
    def person_key(self, identity_id: UUID) -> UUID: ...

    def ever_shared_person(self, first_identity_id: UUID, second_identity_id: UUID) -> bool: ...


@dataclass(frozen=True, slots=True)
class GroupDecisionConflicts:
    """Use both current and historical verified links to keep voters independent."""

    person_links: GroupGovernancePersonAuthority
    interested_ids: Collection[UUID]

    def same_person(self, first: UUID, second: UUID) -> bool:
        return self.person_links.person_key(first) == self.person_links.person_key(
            second
        ) or self.person_links.ever_shared_person(first, second)

    def interested(self, identity_id: UUID) -> bool:
        return any(self.same_person(identity_id, interested) for interested in self.interested_ids)

    def may_vote(
        self,
        *,
        voter_id: UUID,
        membership_id: UUID,
        seat: ExecutiveAppointmentSnapshot,
        seats: Collection[ExecutiveAppointmentSnapshot] = (),
    ) -> bool:
        if self.interested(voter_id):
            return False
        if seat.user_id == voter_id and seat.membership_id == membership_id:
            return True
        # An unconflicted incumbent is needed in their own seat. An alternate
        # account linked to that incumbent cannot be used as a substitute either.
        return self.interested(seat.user_id) and not any(
            other.id != seat.id and self.same_person(voter_id, other.user_id) for other in seats
        )
