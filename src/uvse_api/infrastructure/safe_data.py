"""Bounded, non-credential data at durable evidence/replay boundaries."""

import json
import re

from pydantic import JsonValue

_SENSITIVE = {
    "password",
    "newpassword",
    "oldpassword",
    "pin",
    "walletpin",
    "pinconfirmation",
    "code",
    "otp",
    "totp",
    "totpcode",
    "totpsecret",
    "secret",
    "otpauthuri",
    "token",
    "accesstoken",
    "refreshtoken",
    "recoverycode",
    "recoverycodes",
    "authorization",
    "file",
    "content",
    "documentcontent",
    "privatekey",
    "verificationtoken",
}


def identifier(value: str, *, limit: int = 120) -> str:
    if len(value) > limit or not re.fullmatch(r"[a-z][a-z0-9_.:-]*", value):
        raise ValueError("Expected a bounded machine identifier")
    return value


def safe_json(data: dict[str, JsonValue]) -> dict[str, JsonValue]:
    """Reject secret-bearing request/results, never retain the command input itself.

    This foundation deliberately cannot replay token issuance/PIN/OTP commands.
    Their later domains need purpose-specific encrypted or proof-based recovery.
    Callers must return allowlisted public snapshots; this is a secondary guard,
    not a general-purpose PII classifier.
    """

    def validate(value: JsonValue, depth: int = 0) -> None:
        if depth > 8:
            raise ValueError("Replay data is too deeply nested")
        if isinstance(value, dict):
            for key, child in value.items():
                if not isinstance(key, str) or re.sub(r"[^a-z0-9]", "", key.lower()) in _SENSITIVE:
                    raise ValueError("Idempotency data contains sensitive material")
                validate(child, depth + 1)
        elif isinstance(value, list):
            for child in value:
                validate(child, depth + 1)

    validate(data)
    encoded = json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False)
    if len(encoded.encode()) > 16384:
        raise ValueError("Replay data exceeds the size limit")
    result: dict[str, JsonValue] = json.loads(encoded)
    return result
