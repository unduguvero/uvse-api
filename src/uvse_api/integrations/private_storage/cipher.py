"""Authenticated document encryption bound to an exact owner, asset and type."""

import base64
import binascii
import os
from uuid import UUID

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from pydantic import SecretStr

MAX_DOCUMENT_BYTES = 4 * 1024 * 1024
_DOCUMENT_TYPES = {"national_id_front", "national_id_back", "passport"}


class PrivateAssetCipher:
    def __init__(self, encryption_key: SecretStr | str) -> None:
        encoded = (
            encryption_key.get_secret_value()
            if isinstance(encryption_key, SecretStr)
            else encryption_key
        )
        try:
            key = base64.b64decode(encoded.encode("ascii"), altchars=b"-_", validate=True)
        except (UnicodeError, ValueError, binascii.Error):
            raise ValueError("private_storage_key_invalid") from None
        if len(key) != 32 or base64.urlsafe_b64encode(key).decode("ascii") != encoded:
            raise ValueError("private_storage_key_invalid")
        self._cipher = AESGCM(key)

    @staticmethod
    def _aad(asset_id: UUID, user_id: UUID, document_type: str) -> bytes:
        if document_type not in _DOCUMENT_TYPES:
            raise ValueError("private_document_unavailable")
        return b"uvse:kyc:v1\x00" + asset_id.bytes + user_id.bytes + document_type.encode("ascii")

    def seal(self, content: bytes, *, asset_id: UUID, user_id: UUID, document_type: str) -> bytes:
        if not 1 <= len(content) <= MAX_DOCUMENT_BYTES:
            raise ValueError("private_document_unavailable")
        nonce = os.urandom(12)
        return nonce + self._cipher.encrypt(
            nonce, content, self._aad(asset_id, user_id, document_type)
        )

    def open(
        self, ciphertext: bytes, *, asset_id: UUID, user_id: UUID, document_type: str
    ) -> bytes:
        if not 29 <= len(ciphertext) <= MAX_DOCUMENT_BYTES + 28:
            raise ValueError("private_document_unavailable")
        try:
            return self._cipher.decrypt(
                ciphertext[:12], ciphertext[12:], self._aad(asset_id, user_id, document_type)
            )
        except InvalidTag:
            raise ValueError("private_document_unavailable") from None

    @staticmethod
    def _recovery_aad(asset_id: UUID, user_id: UUID) -> bytes:
        return b"uvse:factor-recovery-photo-id:v1\x00" + asset_id.bytes + user_id.bytes

    def seal_recovery(self, content: bytes, *, asset_id: UUID, user_id: UUID) -> bytes:
        if not 1 <= len(content) <= MAX_DOCUMENT_BYTES:
            raise ValueError("private_document_unavailable")
        nonce = os.urandom(12)
        return nonce + self._cipher.encrypt(nonce, content, self._recovery_aad(asset_id, user_id))

    def open_recovery(self, ciphertext: bytes, *, asset_id: UUID, user_id: UUID) -> bytes:
        if not 29 <= len(ciphertext) <= MAX_DOCUMENT_BYTES + 28:
            raise ValueError("private_document_unavailable")
        try:
            return self._cipher.decrypt(
                ciphertext[:12], ciphertext[12:], self._recovery_aad(asset_id, user_id)
            )
        except InvalidTag:
            raise ValueError("private_document_unavailable") from None
