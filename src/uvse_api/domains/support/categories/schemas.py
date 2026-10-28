"""Response fields match Django's TicketCategorySchema."""

from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class TicketCategoryRead(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: UUID
    name: str = Field(max_length=100)
    description: str
