"""Profile-avatar encryption with an isolated key domain and authenticated context."""

import base64
import binascii
import os
from typing import Literal
from uuid import UUID

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from pydantic import SecretStr

from uvse_api.integrations.private_storage.cipher import MAX_DOCUMENT_BYTES

AvatarVariant = Literal["source", "thumbnail"]


class ProfileAvatarCipher:
    def __init__(self, encryption_key: SecretStr | str) -> None:
        encoded = (
            encryption_key.get_secret_value()
            if isinstance(encryption_key, SecretStr)
            else encryption_key
        )
        try:
            key = base64.b64decode(encoded.encode("ascii"), altchars=b"-_", validate=True)
        except (UnicodeError, ValueError, binascii.Error):
            raise ValueError("profile_avatar_key_invalid") from None
        if len(key) != 32 or base64.urlsafe_b64encode(key).decode("ascii") != encoded:
            raise ValueError("profile_avatar_key_invalid")
        self._cipher = AESGCM(key)

    @staticmethod
    def _aad(avatar_id: UUID, user_id: UUID, variant: AvatarVariant) -> bytes:
        return b"uvse:profile-avatar:v1\x00" + avatar_id.bytes + user_id.bytes + variant.encode()

    def seal(
        self,
        content: bytes,
        *,
        avatar_id: UUID,
        user_id: UUID,
        variant: AvatarVariant = "source",
    ) -> bytes:
        if variant not in {"source", "thumbnail"} or not 1 <= len(content) <= MAX_DOCUMENT_BYTES:
            raise ValueError("profile_avatar_unavailable")
        nonce = os.urandom(12)
        return nonce + self._cipher.encrypt(nonce, content, self._aad(avatar_id, user_id, variant))

    def open(
        self,
        ciphertext: bytes,
        *,
        avatar_id: UUID,
        user_id: UUID,
        variant: AvatarVariant = "source",
    ) -> bytes:
        if (
            variant not in {"source", "thumbnail"}
            or not 29 <= len(ciphertext) <= MAX_DOCUMENT_BYTES + 28
        ):
            raise ValueError("profile_avatar_unavailable")
        try:
            return self._cipher.decrypt(
                ciphertext[:12], ciphertext[12:], self._aad(avatar_id, user_id, variant)
            )
        except InvalidTag:
            raise ValueError("profile_avatar_unavailable") from None
