"""KES amounts are represented as exact integer cents at every boundary."""

import pytest

from uvse_api.domains.finance.money import format_kes_minor_units, parse_kes_amount


@pytest.mark.parametrize(
    ("amount", "expected_minor"),
    [
        ("0", 0),
        ("0.01", 1),
        ("1", 100),
        ("1.2", 120),
        ("1.20", 120),
        ("92233720368547758.07", 9_223_372_036_854_775_807),
    ],
)
def test_parse_kes_amount_uses_exact_minor_units(amount: str, expected_minor: int) -> None:
    assert parse_kes_amount(amount) == expected_minor


@pytest.mark.parametrize("amount", ["", " 1", "1 ", "+1", "-1", "01", "1.001", "1e2", "NaN"])
def test_parse_kes_amount_rejects_ambiguous_or_inexact_values(amount: str) -> None:
    with pytest.raises(ValueError, match="money_amount_invalid"):
        parse_kes_amount(amount)


def test_parse_kes_amount_rejects_binary_float() -> None:
    with pytest.raises(TypeError, match="money_amount_must_be_string"):
        parse_kes_amount(0.1)


def test_parse_kes_amount_rejects_signed_64_bit_overflow() -> None:
    with pytest.raises(ValueError, match="money_amount_overflow"):
        parse_kes_amount("92233720368547758.08")


@pytest.mark.parametrize(
    ("minor_units", "expected"),
    [(0, "0.00"), (1, "0.01"), (120, "1.20"), (12345, "123.45")],
)
def test_format_kes_amount(minor_units: int, expected: str) -> None:
    assert format_kes_minor_units(minor_units) == expected


@pytest.mark.parametrize("minor_units", [-1, True, 1.5, 9_223_372_036_854_775_808])
def test_format_kes_rejects_invalid_minor_units(minor_units: object) -> None:
    with pytest.raises((TypeError, ValueError)):
        format_kes_minor_units(minor_units)
