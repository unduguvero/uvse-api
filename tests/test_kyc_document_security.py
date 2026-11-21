"""Synthetic KYC PDF validation and ClamAV streaming contract tests."""

from __future__ import annotations

import socket
import struct
import threading
from io import BytesIO
from pathlib import Path

import pytest
from pypdf import PdfWriter
from pypdf.actions import JavaScript

from uvse_api.integrations.private_storage.pdfs import canonical_pdf
from uvse_api.integrations.private_storage.virus_scan import ClamdInstreamScanner


def pdf_bytes(
    *, pages: int = 1, encrypted: bool = False, active: bool = False, attachment: bool = False
) -> bytes:
    writer = PdfWriter()
    for _ in range(pages):
        writer.add_blank_page(width=200, height=200)
    if active:
        writer.add_open_action(JavaScript("app.alert('not allowed');"))
    if attachment:
        writer.add_attachment("evidence.txt", b"nested content")
    if encrypted:
        writer.encrypt("synthetic-password")
    output = BytesIO()
    writer.write(output)
    return output.getvalue()


def test_canonical_pdf_accepts_bounded_synthetic_document() -> None:
    result = canonical_pdf(pdf_bytes(pages=2), content_type="application/pdf")

    assert result.media_type == "application/pdf"
    assert result.page_count == 2
    assert result.content.startswith(b"%PDF-")


@pytest.mark.parametrize(
    ("content", "content_type"),
    [
        (b"not a PDF", "application/pdf"),
        (pdf_bytes(), "image/png"),
        (pdf_bytes(pages=11), "application/pdf"),
        (pdf_bytes(encrypted=True), "application/pdf"),
        (pdf_bytes(active=True), "application/pdf"),
        (pdf_bytes(attachment=True), "application/pdf"),
        (b"%PDF-" + b"x" * (10 * 1024 * 1024), "application/pdf"),
    ],
)
def test_canonical_pdf_rejects_unsupported_or_unsafe_documents(
    content: bytes, content_type: str
) -> None:
    with pytest.raises(ValueError, match="kyc_document_invalid"):
        canonical_pdf(content, content_type=content_type)


@pytest.mark.parametrize(
    ("response", "error"),
    [
        (b"stream: OK\0", None),
        (b"stream: Synthetic.Test FOUND\0", "kyc_document_infected"),
        (b"stream: ERROR\0", "kyc_scanner_unavailable"),
    ],
)
def test_clamd_stream_protocol_fails_closed(
    tmp_path: Path, response: bytes, error: str | None
) -> None:
    socket_path = str(tmp_path / "clamd.sock")
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(socket_path)
    server.listen(1)

    def respond() -> None:
        connection, _ = server.accept()
        with connection:
            command = bytearray()
            while not command.endswith(b"\0"):
                command.extend(connection.recv(1))
            assert bytes(command) == b"zINSTREAM\0"
            chunks: list[bytes] = []
            while True:
                header = bytearray()
                while len(header) < 4:
                    header.extend(connection.recv(4 - len(header)))
                size = struct.unpack("!I", header)[0]
                if size == 0:
                    break
                remaining = size
                while remaining:
                    chunk = connection.recv(remaining)
                    chunks.append(chunk)
                    remaining -= len(chunk)
            assert b"".join(chunks) == b"synthetic PDF content"
            connection.sendall(response)

    thread = threading.Thread(target=respond, daemon=True)
    thread.start()
    scanner = ClamdInstreamScanner(socket_path=socket_path, timeout_seconds=1.0)
    try:
        if error is None:
            scanner.scan(b"synthetic PDF content")
        else:
            with pytest.raises(ValueError, match=error):
                scanner.scan(b"synthetic PDF content")
    finally:
        server.close()
        thread.join(timeout=2)
