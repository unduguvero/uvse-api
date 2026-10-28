"""Strict structural comparison for independently captured Django/FastAPI JSON."""

from pydantic import ValidationError

from uvse_api.domains.support.categories.schemas import TicketCategoryRead


def normalize_categories(payload: object) -> list[dict[str, str]]:
    if not isinstance(payload, list):
        raise ValueError("Expected a JSON array of ticket categories")

    normalized: list[dict[str, str]] = []
    for item in payload:
        if not isinstance(item, dict):
            raise ValueError("Each category must be a JSON object")
        try:
            category = TicketCategoryRead.model_validate(item)
        except ValidationError as exc:
            raise ValueError("Category JSON does not match the expected schema") from exc
        normalized.append(
            {
                "id": str(category.id),
                "name": category.name,
                "description": category.description,
            }
        )
    return normalized


def compare_captured_responses(django_json: object, fastapi_json: object) -> tuple[bool, str]:
    """Compare order and exact public fields without printing sensitive response data."""
    expected = normalize_categories(django_json)
    actual = normalize_categories(fastapi_json)

    if len(expected) != len(actual):
        return False, f"Count differs: Django={len(expected)}, FastAPI={len(actual)}"

    for index, (left, right) in enumerate(zip(expected, actual, strict=True)):
        if left != right:
            return False, f"Mismatch at category index {index} (contents omitted)"

    return True, f"Parity confirmed for {len(expected)} categories"
