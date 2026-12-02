"""Stable domain inputs for versioned Grow program catalogue content."""

from dataclasses import dataclass
from datetime import datetime


@dataclass(frozen=True, slots=True)
class GrowProgramContent:
    title: str
    objective: str
    sponsor: str
    eligibility: str
    capacity: int | None
    enrollment_mode: str
    enrollment_opens_at: datetime
    enrollment_closes_at: datetime
    schedule: str
    budget_minor: int | None
    benefits: str
    terms: str
