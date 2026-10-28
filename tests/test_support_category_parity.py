"""Validate exact Django-Ninja schema parity and safe diagnostics."""

import pytest

from uvse_api.domains.support.categories.parity import compare_captured_responses


def test_matching_responses_with_uuid_normalization() -> None:
    django_payload = [
        {
            "id": "00000000-0000-0000-0000-0000000000AB",
            "name": "Billing",
            "description": "",
        }
    ]
    fastapi_payload = [
        {
            "id": "00000000-0000-0000-0000-0000000000ab",
            "name": "Billing",
            "description": "",
        }
    ]
    assert compare_captured_responses(django_payload, fastapi_payload) == (
        True,
        "Parity confirmed for 1 categories",
    )


def test_empty_lists_are_equivalent() -> None:
    assert compare_captured_responses([], []) == (True, "Parity confirmed for 0 categories")


def test_mismatch_is_detected_without_exposing_category_data() -> None:
    left = [
        {
            "id": "00000000-0000-0000-0000-000000000001",
            "name": "Billing",
            "description": "",
        }
    ]
    right = [
        {
            "id": "00000000-0000-0000-0000-000000000001",
            "name": "Billing",
            "description": "Sensitive",
        }
    ]
    match, reason = compare_captured_responses(left, right)
    assert not match
    assert "index 0" in reason
    assert "Sensitive" not in reason


def test_extra_response_fields_are_rejected() -> None:
    entry = {
        "id": "00000000-0000-0000-0000-000000000001",
        "name": "Billing",
        "description": "",
        "private_note": "do not disclose",
    }
    with pytest.raises(ValueError, match="expected schema"):
        compare_captured_responses([entry], [entry])


def test_invalid_top_level_response_rejected() -> None:
    with pytest.raises(ValueError, match="JSON array"):
        compare_captured_responses({"categories": []}, [])
