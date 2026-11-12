"""Read the current verified-person association without exposing link tables to Finance."""

from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from uvse_api.domains.iam.persons.contracts import PersonLinkAuthority
from uvse_api.domains.iam.persons.models import IdentityPersonBinding


class SqlPersonLinkAuthority(PersonLinkAuthority):
    def __init__(self, session: Session) -> None:
        self.session = session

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

    def person_key(self, identity_id: UUID) -> UUID:
        return (
            self.session.scalar(
                select(IdentityPersonBinding.person_id).where(
                    IdentityPersonBinding.identity_id == identity_id
                )
            )
            or identity_id
        )
