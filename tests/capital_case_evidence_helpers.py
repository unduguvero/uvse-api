"""Synthetic exact capital evidence fixtures for the guarded API tests."""

from collections.abc import Mapping
from hashlib import sha256
from io import BytesIO
from typing import TypedDict, cast
from uuid import UUID

from PIL import Image
from pypdf import PdfWriter
from test_signup_http import Setup


class EvidenceMeta(TypedDict):
    evidence_id: str
    evidence_sha256: str
    page_count: int | None
    byte_size: int


def evidence_path(branch: UUID, case_id: UUID | str, purpose: str) -> str:
    return f"/api/v1/admin/finance/share-capital/issuers/{branch}/evidence/{purpose}/{case_id}"


def synthetic_document(media_type: str = "image/png") -> bytes:
    stream = BytesIO()
    if media_type == "application/pdf":
        writer = PdfWriter()
        writer.add_blank_page(240, 320)
        writer.add_blank_page(240, 320)
        writer.write(stream)
    else:
        Image.new("RGB", (20, 24), (60, 110, 180)).save(stream, format="PNG")
    return stream.getvalue()


def upload_source(
    setup: Setup,
    maker: dict[str, str],
    branch: UUID,
    terms_id: UUID | str,
    case_id: UUID | str,
    purpose: str,
    *,
    media_type: str = "image/png",
) -> tuple[str, EvidenceMeta]:
    path = evidence_path(branch, case_id, purpose)
    creation = setup.client.post(
        path,
        headers={**maker, "Content-Type": media_type},
        params={"issuer_terms_id": str(terms_id)},
        content=synthetic_document(media_type),
    )
    assert creation.status_code == 201, creation.text
    view = cast(EvidenceMeta, creation.json())
    assert view["page_count"] == (2 if media_type == "application/pdf" else None)
    return f"{path}/{view['evidence_id']}?issuer_terms_id={terms_id}", view


def inspect_source(setup: Setup, path: str, reviewer: dict[str, str], digest: str) -> None:
    read = setup.client.get(path, headers=reviewer)
    assert read.status_code == 200, read.text
    assert read.headers["content-disposition"] == "attachment"
    assert read.headers["cache-control"] == "no-store"
    assert sha256(read.content).hexdigest() == digest


def upload_dividend_sources(
    setup: Setup,
    maker: dict[str, str],
    branch: UUID,
    terms_id: UUID | str,
    case_id: UUID | str,
) -> dict[str, str]:
    refs = {}
    for name in ("accounts", "resolution", "withholding"):
        _, view = upload_source(
            setup,
            maker,
            branch,
            terms_id,
            case_id,
            f"dividend_{name}",
            media_type="application/pdf" if name == "accounts" else "image/png",
        )
        refs[f"{name}_evidence_id"] = view["evidence_id"]
        refs[f"{name}_sha256"] = view["evidence_sha256"]
    return refs


def inspect_dividend_sources(
    setup: Setup,
    reviewer: dict[str, str],
    branch: UUID,
    terms_id: UUID | str,
    case_id: UUID | str,
    refs: Mapping[str, object],
) -> None:
    for name in ("accounts", "resolution", "withholding"):
        path = evidence_path(branch, case_id, f"dividend_{name}")
        inspect_source(
            setup,
            f"{path}/{refs[f'{name}_evidence_id']}?issuer_terms_id={terms_id}",
            reviewer,
            str(refs[f"{name}_sha256"]),
        )
