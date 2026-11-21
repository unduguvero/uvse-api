"""Authenticated document encryption bound to an exact owner, asset and type."""

import base64
import binascii
import os
from uuid import UUID

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from pydantic import SecretStr

MAX_DOCUMENT_BYTES = 4 * 1024 * 1024
_DOCUMENT_TYPES = {
    "national_id_front",
    "national_id_back",
    "national_id_combined",
    "passport",
    "kra_pin_certificate",
}
_IDENTIFIER_TYPES = {"national_id_number", "passport_number", "kra_pin"}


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

    def seal(
        self,
        content: bytes,
        *,
        asset_id: UUID,
        user_id: UUID,
        document_type: str,
        max_bytes: int = MAX_DOCUMENT_BYTES,
    ) -> bytes:
        if type(max_bytes) is not int or not 1 <= len(content) <= max_bytes:
            raise ValueError("private_document_unavailable")
        nonce = os.urandom(12)
        return nonce + self._cipher.encrypt(
            nonce, content, self._aad(asset_id, user_id, document_type)
        )

    def open(
        self,
        ciphertext: bytes,
        *,
        asset_id: UUID,
        user_id: UUID,
        document_type: str,
        max_bytes: int = MAX_DOCUMENT_BYTES,
    ) -> bytes:
        if type(max_bytes) is not int or not 29 <= len(ciphertext) <= max_bytes + 28:
            raise ValueError("private_document_unavailable")
        try:
            return self._cipher.decrypt(
                ciphertext[:12], ciphertext[12:], self._aad(asset_id, user_id, document_type)
            )
        except InvalidTag:
            raise ValueError("private_document_unavailable") from None

    @staticmethod
    def _identifier_aad(user_id: UUID, field_type: str) -> bytes:
        if field_type not in _IDENTIFIER_TYPES:
            raise ValueError("private_document_unavailable")
        return b"uvse:kyc:identifier:v1\x00" + user_id.bytes + field_type.encode("ascii")

    def seal_identifier(self, value: str, *, user_id: UUID, field_type: str) -> bytes:
        try:
            content = value.encode("ascii")
        except UnicodeEncodeError:
            raise ValueError("kyc_identifier_invalid") from None
        if not 1 <= len(content) <= 64:
            raise ValueError("kyc_identifier_invalid")
        nonce = os.urandom(12)
        return nonce + self._cipher.encrypt(
            nonce, content, self._identifier_aad(user_id, field_type)
        )

    def open_identifier(self, ciphertext: bytes, *, user_id: UUID, field_type: str) -> str:
        if not 29 <= len(ciphertext) <= 92:
            raise ValueError("private_document_unavailable")
        try:
            plaintext = self._cipher.decrypt(
                ciphertext[:12], ciphertext[12:], self._identifier_aad(user_id, field_type)
            )
            return plaintext.decode("ascii")
        except (InvalidTag, UnicodeDecodeError):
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
