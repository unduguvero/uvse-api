"""Validated editable profile values and immutable safe snapshots."""

import unicodedata
from dataclasses import dataclass
from datetime import datetime
from typing import Annotated
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator


class ProfileValues(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    first_name: Annotated[str, Field(min_length=1, max_length=80)]
    middle_name: Annotated[str, Field(max_length=80)] | None = None
    last_name: Annotated[str, Field(min_length=1, max_length=80)]
    phone: Annotated[str, Field(pattern=r"^\+[1-9][0-9]{7,14}$", max_length=16)]

    @field_validator("first_name", "last_name", "middle_name", mode="before")
    @classmethod
    def clean_name(cls, value: object) -> object:
        if isinstance(value, str):
            value = value.strip()
            if any(unicodedata.category(char) == "Cc" for char in value):
                raise ValueError("Profile names cannot contain control characters")
        return value

    @field_validator("middle_name")
    @classmethod
    def empty_middle(cls, value: str | None) -> str | None:
        return value or None


@dataclass(frozen=True, slots=True)
class ProfileSnapshot:
    user_id: UUID
    first_name: str
    middle_name: str | None
    last_name: str
    phone: str
    revision: int


@dataclass(frozen=True, slots=True)
class ProfileAvatarDescriptor:
    id: UUID
    version: int
    media_type: str
    byte_length: int
    width: int
    height: int
    updated_at: datetime
