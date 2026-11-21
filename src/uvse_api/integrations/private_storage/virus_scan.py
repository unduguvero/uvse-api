"""Fail-closed ClamAV INSTREAM client for bounded private evidence."""

import socket
import struct
from typing import Protocol

from uvse_api.integrations.private_storage.pdfs import MAX_KYC_PDF_BYTES

_CHUNK_BYTES = 64 * 1024
_MAX_REPLY_BYTES = 4096


class VirusScanner(Protocol):
    def scan(self, content: bytes) -> None: ...


class ClamdInstreamScanner:
    """Scan bytes over a local Unix socket using ClamAV's framed INSTREAM protocol."""

    def __init__(self, *, socket_path: str, timeout_seconds: float = 10.0) -> None:
        if not socket_path or not 0 < timeout_seconds <= 60:
            raise ValueError("kyc_scanner_unavailable")
        self.socket_path = socket_path
        self.timeout_seconds = timeout_seconds

    def scan(self, content: bytes) -> None:
        if not 1 <= len(content) <= MAX_KYC_PDF_BYTES:
            raise ValueError("kyc_document_invalid")
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
                connection.settimeout(self.timeout_seconds)
                connection.connect(self.socket_path)
                connection.sendall(b"zINSTREAM\0")
                for offset in range(0, len(content), _CHUNK_BYTES):
                    chunk = content[offset : offset + _CHUNK_BYTES]
                    connection.sendall(struct.pack("!I", len(chunk)))
                    connection.sendall(chunk)
                connection.sendall(b"\x00\x00\x00\x00")
                response = bytearray()
                while len(response) < _MAX_REPLY_BYTES:
                    chunk = connection.recv(min(1024, _MAX_REPLY_BYTES - len(response)))
                    if not chunk:
                        break
                    response.extend(chunk)
                    if b"\0" in response:
                        break
        except OSError:
            raise ValueError("kyc_scanner_unavailable") from None

        reply = bytes(response).split(b"\0", maxsplit=1)[0]
        if reply.startswith(b"stream: ") and reply.endswith(b" OK"):
            return
        if reply.startswith(b"stream: ") and reply.endswith(b" FOUND"):
            raise ValueError("kyc_document_infected")
        raise ValueError("kyc_scanner_unavailable")
