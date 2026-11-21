"""Bounded structural validation for private KYC PDF evidence."""

from dataclasses import dataclass, field
from io import BytesIO
from warnings import catch_warnings, simplefilter

from pypdf import PdfReader
from pypdf.errors import PyPdfError
from pypdf.generic import DictionaryObject

MAX_KYC_PDF_BYTES = 10 * 1024 * 1024
MAX_KYC_PDF_PAGES = 10
MAX_PDF_XREF_ENTRIES = 25_000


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


def canonical_pdf(content: bytes, *, content_type: str) -> CanonicalPdf:
    """Validate file signature, parser limits, page count and active PDF features.

    The supplied PDF is preserved byte-for-byte for evidentiary integrity after
    its signature and structure are checked. Malware scanning is a separate,
    mandatory step in the KYC service before a PDF is stored for review.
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
            if _has_forbidden_catalog_content(reader):
                raise ValueError("kyc_document_invalid")
    except (PyPdfError, Warning, OSError, TypeError, KeyError, IndexError, RecursionError):
        raise ValueError("kyc_document_invalid") from None
    return CanonicalPdf(content, "application/pdf", page_count)
