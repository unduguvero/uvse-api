"""Narrow IAM-owned read contract for separation-of-duties checks."""

from typing import Protocol
from uuid import UUID


class PersonLinkAuthority(Protocol):
    def shared_person(self, first_identity_id: UUID, second_identity_id: UUID) -> UUID | None: ...

    def person_key(self, identity_id: UUID) -> UUID: ...
