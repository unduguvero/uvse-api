"""Read the current verified-person association without exposing link tables to Finance."""

from collections.abc import Iterable
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.persons.contracts import PersonLinkAuthority
from uvse_api.domains.iam.persons.models import IdentityPersonBinding, IdentityPersonEvent


class SqlPersonLinkAuthority(PersonLinkAuthority):
    def __init__(self, session: Session) -> None:
        self.session = session

    def lock_identities(self, identity_ids: Iterable[UUID], *, nowait: bool = False) -> None:
        ordered_ids = tuple(sorted(set(identity_ids)))
        if not ordered_ids:
            return
        locked_ids = tuple(
            self.session.scalars(
                select(Identity.id)
                .where(Identity.id.in_(ordered_ids))
                .order_by(Identity.id)
                .with_for_update(nowait=nowait)
            )
        )
        if locked_ids != ordered_ids:
            raise ValueError("identity_unavailable")

    def shared_person(self, first_identity_id: UUID, second_identity_id: UUID) -> UUID | None:
        if first_identity_id == second_identity_id:
            return None
        first_person = self.session.scalar(
            select(IdentityPersonBinding.person_id).where(
                IdentityPersonBinding.identity_id == first_identity_id
            )
        )
        if first_person is None:
            return None
        second_person = self.session.scalar(
            select(IdentityPersonBinding.person_id).where(
                IdentityPersonBinding.identity_id == second_identity_id
            )
        )
        return first_person if second_person == first_person else None

    def ever_shared_person(self, first_identity_id: UUID, second_identity_id: UUID) -> bool:
        if first_identity_id == second_identity_id:
            return True
        first_linked_people = select(IdentityPersonEvent.person_id).where(
            IdentityPersonEvent.identity_id == first_identity_id,
            IdentityPersonEvent.event_type == "linked",
        )
        return (
            self.session.scalar(
                select(IdentityPersonEvent.id)
                .where(
                    IdentityPersonEvent.identity_id == second_identity_id,
                    IdentityPersonEvent.event_type == "linked",
                    IdentityPersonEvent.person_id.in_(first_linked_people),
                )
                .limit(1)
            )
            is not None
        )

    def person_key(self, identity_id: UUID) -> UUID:
        return (
            self.session.scalar(
                select(IdentityPersonBinding.person_id).where(
                    IdentityPersonBinding.identity_id == identity_id
                )
            )
            or identity_id
        )
