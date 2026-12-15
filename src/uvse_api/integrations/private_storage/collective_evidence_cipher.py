"""Purpose-separated encryption for bounded collective financial evidence."""

from base64 import b64decode, urlsafe_b64encode
from hmac import digest
from os import urandom

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

_PURPOSE = b"uvse:collective-goal-evidence:v1\x00"


class CollectiveEvidenceCipher:
    def __init__(self, encoded: str) -> None:
        try:
            key = b64decode(encoded.encode("ascii"), altchars=b"-_", validate=True)
        except (ValueError, UnicodeError):
            raise ValueError("collective_evidence_key_invalid") from None
        if len(key) != 32 or urlsafe_b64encode(key).decode("ascii") != encoded:
            raise ValueError("collective_evidence_key_invalid")
        self._cipher = AESGCM(digest(key, _PURPOSE, "sha256"))

    def seal(self, content: bytes, binding: bytes) -> bytes:
        nonce = urandom(12)
        return nonce + self._cipher.encrypt(nonce, content, _PURPOSE + binding)

    def open(self, payload: bytes, binding: bytes) -> bytes:
        try:
            return self._cipher.decrypt(payload[:12], payload[12:], _PURPOSE + binding)
        except InvalidTag:
            raise ValueError("collective_evidence_unavailable") from None
