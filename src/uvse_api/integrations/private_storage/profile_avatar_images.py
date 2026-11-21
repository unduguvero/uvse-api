"""Canonical private profile images and bounded square display thumbnails."""

from dataclasses import dataclass
from io import BytesIO

from PIL import Image, ImageOps, UnidentifiedImageError

from uvse_api.integrations.private_storage.images import CanonicalImage, canonical_image

MAX_AVATAR_THUMBNAIL_EDGE = 512


@dataclass(frozen=True, slots=True)
class CanonicalAvatar:
    source: CanonicalImage
    thumbnail: CanonicalImage


def canonical_avatar(content: bytes, *, content_type: str) -> CanonicalAvatar:
    source = canonical_image(content, content_type=content_type)
    try:
        with Image.open(BytesIO(source.content)) as image:
            image.load()
            edge = min(MAX_AVATAR_THUMBNAIL_EDGE, image.width, image.height)
            square = ImageOps.fit(
                image.convert("RGB"),
                (edge, edge),
                method=Image.Resampling.LANCZOS,
                centering=(0.5, 0.5),
            )
            output = BytesIO()
            format_name = "JPEG" if source.media_type == "image/jpeg" else "PNG"
            save_options = {"quality": 90} if format_name == "JPEG" else {}
            square.save(output, format=format_name, **save_options)
            thumbnail = CanonicalImage(
                content=output.getvalue(),
                media_type=source.media_type,
                width=square.width,
                height=square.height,
            )
            return CanonicalAvatar(source, thumbnail)
    except (OSError, ValueError, UnidentifiedImageError):
        raise ValueError("profile_avatar_invalid") from None
