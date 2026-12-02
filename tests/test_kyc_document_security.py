"""Synthetic KYC PDF validation and ClamAV streaming contract tests."""

from __future__ import annotations

import socket
import struct
import threading
from io import BytesIO
from pathlib import Path

import pytest
from fastapi import Request
from pydantic import SecretStr
from pypdf import PdfWriter
from pypdf.actions import JavaScript
from pypdf.generic import DictionaryObject, NameObject
from sqlalchemy.orm import Session

from uvse_api.api.journeys import application
from uvse_api.api.journeys.kyc import KycWorkflow
from uvse_api.api.journeys.transport import JourneyError
from uvse_api.core.config import Settings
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


def test_manual_pdf_refuses_document_actions_in_bookmark_metadata() -> None:
    writer = PdfWriter()
    writer.add_blank_page(width=200, height=200)
    bookmark = writer.add_outline_item(title="Synthetic bookmark", page_number=0).get_object()
    assert isinstance(bookmark, DictionaryObject)
    bookmark[NameObject("/A")] = DictionaryObject({NameObject("/S"): NameObject("/Launch")})
    output = BytesIO()
    writer.write(output)
    with pytest.raises(ValueError, match="kyc_document_invalid"):
        canonical_pdf(output.getvalue(), content_type="application/pdf", manual_review_only=True)


@pytest.mark.parametrize(
    ("manual", "socket", "allowed"),
    [(False, None, False), (True, None, True), (True, "missing", False), (True, "", False)],
)
def test_route_requires_explicit_opt_in_and_never_falls_back_from_a_socket(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    manual: bool,
    socket: str | None,
    allowed: bool,
) -> None:
    monkeypatch.chdir(tmp_path)
    if manual:
        monkeypatch.setenv("KYC_PDF_MANUAL_REVIEW_WITHOUT_SCANNER", "true")
    else:
        monkeypatch.delenv("KYC_PDF_MANUAL_REVIEW_WITHOUT_SCANNER", raising=False)
    if socket is None:
        monkeypatch.delenv("KYC_CLAMD_SOCKET_PATH", raising=False)
    else:
        monkeypatch.setenv("KYC_CLAMD_SOCKET_PATH", str(tmp_path / socket) if socket else "")
    settings = Settings(
        environment="production",
        private_asset_encryption_key=SecretStr("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="),
    )
    monkeypatch.setattr(application, "get_settings", lambda: settings)
    with Session() as session:
        workflow = KycWorkflow(session, Request({"type": "http"}))
        if socket == "":
            with pytest.raises(JourneyError, match="private_storage_configuration_required"):
                workflow.kyc(private_bytes=True)
            return
        service = workflow.kyc(private_bytes=True)
        assert service.allow_pdf_without_scanner is allowed
        if socket == "missing":
            assert service.scanner is not None
            with pytest.raises(ValueError, match="kyc_scanner_unavailable"):
                service.scanner.scan(pdf_bytes())
        else:
            assert service.scanner is None


@pytest.mark.parametrize("manual_review_only", [False, True])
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
    content: bytes, content_type: str, manual_review_only: bool
) -> None:
    with pytest.raises(ValueError, match="kyc_document_invalid"):
        canonical_pdf(content, content_type=content_type, manual_review_only=manual_review_only)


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
