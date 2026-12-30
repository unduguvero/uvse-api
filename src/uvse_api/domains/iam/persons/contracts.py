"""Narrow IAM-owned read contract for separation-of-duties checks."""

from collections.abc import Iterable
from typing import Protocol
from uuid import UUID


class PersonLinkAuthority(Protocol):
    def lock_identities(self, identity_ids: Iterable[UUID], *, nowait: bool = False) -> None: ...

    def shared_person(self, first_identity_id: UUID, second_identity_id: UUID) -> UUID | None: ...

    def ever_shared_person(self, first_identity_id: UUID, second_identity_id: UUID) -> bool: ...

    def person_key(self, identity_id: UUID) -> UUID: ...
