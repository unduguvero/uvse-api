"""Bounded decode/re-encode strips metadata from supported private documents."""

from dataclasses import dataclass, field
from io import BytesIO
from warnings import catch_warnings

from PIL import Image, ImageOps, UnidentifiedImageError

from uvse_api.integrations.private_storage.cipher import MAX_DOCUMENT_BYTES

MAX_DOCUMENT_PIXELS = 16_000_000
_FORMATS = {"image/jpeg": "JPEG", "image/png": "PNG"}


@dataclass(frozen=True, slots=True)
class CanonicalImage:
    content: bytes = field(repr=False)
    media_type: str
    width: int
    height: int


def canonical_image(content: bytes, *, content_type: str) -> CanonicalImage:
    if content_type not in _FORMATS or not 1 <= len(content) <= MAX_DOCUMENT_BYTES:
        raise ValueError("kyc_document_invalid")
    try:
        # Treat Pillow's decoder warning as a rejection, even when the host
        # warning policy only promotes deprecations. This strengthens validation
        # instead of accepting a document while merely emitting a warning.
        with (
            catch_warnings(action="error", category=Image.DecompressionBombWarning),
            Image.open(BytesIO(content)) as image,
        ):
            if (
                image.format != _FORMATS[content_type]
                or getattr(image, "n_frames", 1) != 1
                or not 1 <= image.width * image.height <= MAX_DOCUMENT_PIXELS
            ):
                raise ValueError("kyc_document_invalid")
            image.load()
            oriented = ImageOps.exif_transpose(image)
            # Fresh pixels, no copied EXIF/ICC/text metadata. Transparency is
            # flattened against white so a reviewer sees a deterministic image.
            with Image.new("RGB", oriented.size, "white") as clean:
                if "A" in oriented.getbands() or "transparency" in oriented.info:
                    with oriented.convert("RGBA") as rgba:
                        clean.paste(rgba, mask=rgba.getchannel("A"))
                else:
                    with oriented.convert("RGB") as rgb:
                        clean.paste(rgb)
                output = BytesIO()
                if content_type == "image/jpeg":
                    clean.save(output, format="JPEG", quality=90)
                else:
                    clean.save(output, format="PNG")
                canonical = output.getvalue()
                if not 1 <= len(canonical) <= MAX_DOCUMENT_BYTES:
                    raise ValueError("kyc_document_invalid")
                return CanonicalImage(canonical, content_type, clean.width, clean.height)
    except (
        UnidentifiedImageError,
        OSError,
        ValueError,
        Image.DecompressionBombError,
        Image.DecompressionBombWarning,
    ):
        raise ValueError("kyc_document_invalid") from None
