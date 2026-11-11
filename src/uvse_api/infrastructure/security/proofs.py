"""Authenticated encryption for recoverable proofs and keyed low-entropy digests."""

import hashlib
import hmac
import json

from cryptography.fernet import Fernet, InvalidToken


class ProofProtector:
    def __init__(self, encryption_key: str, integrity_key: str) -> None:
        if len(integrity_key.encode()) < 32 or integrity_key == encryption_key:
            raise ValueError("An independent high-entropy integrity key is required")
        try:
            self._fernet = Fernet(encryption_key.encode("ascii"))
        except (ValueError, UnicodeEncodeError):
            raise ValueError("A valid proof encryption key is required") from None
        self._integrity_key = integrity_key.encode()

    @staticmethod
    def _validate(value: str, context: str) -> None:
        if not context or len(context) > 256 or "\0" in context or len(value) > 16384:
            raise ValueError("Invalid protected proof input")

    def seal(self, value: str, context: str) -> str:
        self._validate(value, context)
        envelope = json.dumps({"context": context, "value": value}, separators=(",", ":"))
        return self._fernet.encrypt(envelope.encode()).decode("ascii")

    def open(self, sealed: str, context: str) -> str:
        self._validate(sealed, context)
        try:
            envelope = json.loads(self._fernet.decrypt(sealed.encode("ascii")))
            if not isinstance(envelope, dict) or envelope.get("context") != context:
                raise ValueError
            value = envelope.get("value")
            if not isinstance(value, str):
                raise ValueError
            return value
        except (InvalidToken, ValueError, UnicodeError):
            raise ValueError("Invalid protected proof") from None

    def digest(self, value: str, context: str) -> str:
        self._validate(value, context)
        return hmac.new(
            self._integrity_key, context.encode() + b"\0" + value.encode(), hashlib.sha256
        ).hexdigest()
