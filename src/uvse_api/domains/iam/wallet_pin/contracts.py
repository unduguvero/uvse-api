"""Safe PIN status, without credential, key or proof material."""

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class PinSnapshot:
    configured: bool
    revision: int
    attempts_remaining: int
    retry_after_seconds: int
