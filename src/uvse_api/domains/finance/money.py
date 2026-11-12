"""Exact KES minor-unit helpers with strict external-input validation."""

import re

MAX_MINOR_UNITS = 9_223_372_036_854_775_807
_KES_AMOUNT = re.compile(r"(?:0|[1-9][0-9]{0,16})(?:\.[0-9]{1,2})?\Z", re.ASCII)


def parse_kes_amount(value: object) -> int:
    """Parse a plain decimal KES string to signed-64-bit cents without rounding."""
    if not isinstance(value, str):
        raise TypeError("money_amount_must_be_string")
    if _KES_AMOUNT.fullmatch(value) is None:
        raise ValueError("money_amount_invalid")
    whole, separator, fractional = value.partition(".")
    cents = int(fractional.ljust(2, "0")) if separator else 0
    minor_units = int(whole) * 100 + cents
    if minor_units > MAX_MINOR_UNITS:
        raise ValueError("money_amount_overflow")
    return minor_units


def format_kes_minor_units(minor_units: object) -> str:
    """Format a non-negative signed-64-bit KES cent amount as two decimals."""
    if type(minor_units) is not int:
        raise TypeError("money_minor_units_must_be_integer")
    if not 0 <= minor_units <= MAX_MINOR_UNITS:
        raise ValueError("money_minor_units_invalid")
    whole, cents = divmod(minor_units, 100)
    return f"{whole}.{cents:02d}"
