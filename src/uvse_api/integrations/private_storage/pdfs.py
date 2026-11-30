"""Bounded structural validation for private KYC PDF evidence."""

from dataclasses import dataclass, field
from io import BytesIO
from warnings import catch_warnings, simplefilter

from pypdf import PdfReader
from pypdf.errors import PyPdfError
from pypdf.generic import ArrayObject, DictionaryObject, IndirectObject, PdfObject

MAX_KYC_PDF_BYTES = 10 * 1024 * 1024
MAX_KYC_PDF_PAGES = 10
MAX_PDF_XREF_ENTRIES = 25_000
_MAX_MANUAL_PDF_NODES = 50_000
_ACTIVE_KEYS = {
    "/AA",
    "/AcroForm",
    "/Annots",
    "/Collection",
    "/EF",
    "/EmbeddedFiles",
    "/JavaScript",
    "/JS",
    "/OpenAction",
    "/RichMediaContent",
    "/RichMediaSettings",
    "/XFA",
}
_ACTIVE_TYPES = {"/Action", "/EmbeddedFile", "/Filespec"}
_ACTIVE_SUBTYPES = {
    "/GoTo3DView",
    "/GoToE",
    "/GoToR",
    "/Hide",
    "/ImportData",
    "/JavaScript",
    "/Launch",
    "/Movie",
    "/Named",
    "/Rendition",
    "/ResetForm",
    "/RichMediaExecute",
    "/SetOCGState",
    "/Sound",
    "/SubmitForm",
    "/Thread",
    "/Trans",
    "/URI",
}


@dataclass(frozen=True, slots=True)
class CanonicalPdf:
    """Validated original PDF evidence; the bytes are retained without rewriting."""

    content: bytes = field(repr=False)
    media_type: str
    page_count: int


def _has_forbidden_catalog_content(reader: PdfReader) -> bool:
    catalog = reader.root_object
    if any(catalog.get(key) is not None for key in ("/OpenAction", "/AA", "/AcroForm")):
        return True
    names = catalog.get("/Names")
    if names is not None:
        name_tree = names.get_object()
        if not isinstance(name_tree, DictionaryObject) or any(
            name_tree.get(key) is not None for key in ("/EmbeddedFiles", "/JavaScript")
        ):
            return True
    if any(reader.attachment_list):
        return True
    for page in reader.pages:
        page_object = page.get_object()
        if not isinstance(page_object, DictionaryObject):
            return True
        if page_object.get("/AA") is not None or page_object.get("/Annots") is not None:
            return True
    return False


def _name(value: object) -> str | None:
    if isinstance(value, IndirectObject):
        value = value.get_object()
    return value if isinstance(value, str) else None


def _has_manual_review_active_content(reader: PdfReader) -> bool:
    pending: list[PdfObject] = [reader.root_object]
    references: set[tuple[int, int]] = set()
    containers: set[int] = set()
    examined = 0
    while pending:
        if examined + len(pending) > _MAX_MANUAL_PDF_NODES:
            return True
        examined += 1
        value = pending.pop()
        if isinstance(value, IndirectObject):
            ref = (value.idnum, value.generation)
            if ref not in references:
                references.add(ref)
                resolved = value.get_object()
                if isinstance(resolved, PdfObject):
                    pending.append(resolved)
            continue
        if not isinstance(value, (DictionaryObject, ArrayObject)) or id(value) in containers:
            continue
        containers.add(id(value))
        if isinstance(value, DictionaryObject):
            if (
                _ACTIVE_KEYS.intersection(value)
                or _name(value.get("/Type")) in _ACTIVE_TYPES
                or _name(value.get("/S")) in _ACTIVE_SUBTYPES
            ):
                return True
        if examined + len(pending) + len(value) > _MAX_MANUAL_PDF_NODES:
            return True
        pending.extend(value.values() if isinstance(value, DictionaryObject) else value)
    return False


def canonical_pdf(
    content: bytes, *, content_type: str, manual_review_only: bool = False
) -> CanonicalPdf:
    """Validate file signature, parser limits, page count and active PDF features.

    The supplied PDF is preserved byte-for-byte for evidentiary integrity after
    its signature and structure are checked. Manual-only review applies a
    stricter bounded metadata check when the KYC service permits that policy.
    """
    if (
        content_type != "application/pdf"
        or not 1 <= len(content) <= MAX_KYC_PDF_BYTES
        or b"%PDF-" not in content[:1024]
    ):
        raise ValueError("kyc_document_invalid")
    try:
        with catch_warnings():
            simplefilter("error")
            reader = PdfReader(
                BytesIO(content),
                strict=True,
                root_object_recovery_limit=10_000,
                xref_stream_maximum_entries=MAX_PDF_XREF_ENTRIES,
            )
            if reader.is_encrypted:
                raise ValueError("kyc_document_invalid")
            page_count = len(reader.pages)
            if not 1 <= page_count <= MAX_KYC_PDF_PAGES:
                raise ValueError("kyc_document_invalid")
            if _has_forbidden_catalog_content(reader) or (
                manual_review_only and _has_manual_review_active_content(reader)
            ):
                raise ValueError("kyc_document_invalid")
    except (PyPdfError, Warning, OSError, TypeError, KeyError, IndexError, RecursionError):
        raise ValueError("kyc_document_invalid") from None
    return CanonicalPdf(content, "application/pdf", page_count)
