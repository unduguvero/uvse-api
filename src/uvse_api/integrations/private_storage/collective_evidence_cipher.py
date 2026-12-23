"""Purpose-separated encryption for bounded financial evidence."""

from base64 import b64decode, urlsafe_b64encode
from hmac import digest
from os import urandom

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class _FinancialEvidenceCipher:
    _purpose: bytes
    _label: str

    def __init__(self, encoded: str) -> None:
        try:
            key = b64decode(encoded.encode("ascii"), altchars=b"-_", validate=True)
        except (ValueError, UnicodeError):
            raise ValueError(f"{self._label}_evidence_key_invalid") from None
        if len(key) != 32 or urlsafe_b64encode(key).decode("ascii") != encoded:
            raise ValueError(f"{self._label}_evidence_key_invalid")
        self._cipher = AESGCM(digest(key, self._purpose, "sha256"))

    def seal(self, content: bytes, binding: bytes) -> bytes:
        nonce = urandom(12)
        return nonce + self._cipher.encrypt(nonce, content, self._purpose + binding)

    def open(self, payload: bytes, binding: bytes) -> bytes:
        try:
            return self._cipher.decrypt(payload[:12], payload[12:], self._purpose + binding)
        except InvalidTag:
            raise ValueError(f"{self._label}_evidence_unavailable") from None


class CollectiveEvidenceCipher(_FinancialEvidenceCipher):
    _purpose = b"uvse:collective-goal-evidence:v1\x00"
    _label = "collective"


class MatchingClaimEvidenceCipher(_FinancialEvidenceCipher):
    _purpose = b"uvse:grow-matching-claim-evidence:v1\x00"
    _label = "matching_claim"


class WelfareEvidenceCipher(_FinancialEvidenceCipher):
    _purpose = b"uvse:welfare-use-evidence:v1\x00"
    _label = "welfare"


class CapitalCaseEvidenceCipher(_FinancialEvidenceCipher):
    _purpose = b"uvse:issuer-capital-case-evidence:v1\x00"
    _label = "capital_case"


class WelfareProposalEvidenceCipher(_FinancialEvidenceCipher):
    _purpose = b"uvse:welfare-proposal-evidence:v1\x00"
    _label = "welfare_proposal"
