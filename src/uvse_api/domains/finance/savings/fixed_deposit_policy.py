"""Exact local fixed-deposit disclosures under the delegated sandbox policy."""

import json
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from hashlib import sha256
from uuid import UUID

from uvse_api.domains.finance.money import MAX_MINOR_UNITS

_FIXED_DEPOSIT_DEFAULT_VERSION = 1
_FIXED_DEPOSIT_MINIMUM_MINOR = 100_000
_FIXED_DEPOSIT_TERM_DAYS = 90
_FIXED_DEPOSIT_ANNUAL_RATE_BASIS_POINTS = 200
_ANNUAL_INTEREST_DENOMINATOR = 365 * 10_000


@dataclass(frozen=True, slots=True)
class FixedDepositQuote:
    policy_version: int
    principal_minor: int
    currency: str
    term_days: int
    annual_rate_basis_points: int
    interest_minor: int
    maturity_amount_minor: int
    early_withdrawal_allowed: bool
    maturity_destination: str

    @property
    def terms_digest(self) -> str:
        canonical = json.dumps(asdict(self), sort_keys=True, separators=(",", ":"))
        return sha256(canonical.encode()).hexdigest()


def quote_sandbox_fixed_deposit(principal_minor: int) -> FixedDepositQuote:
    """Quote simple actual/365 interest using whole minor units and half-up rounding."""
    if type(principal_minor) is not int or not (
        _FIXED_DEPOSIT_MINIMUM_MINOR <= principal_minor <= MAX_MINOR_UNITS
    ):
        raise ValueError("finance_fixed_deposit_principal_invalid")
    numerator = principal_minor * _FIXED_DEPOSIT_TERM_DAYS * _FIXED_DEPOSIT_ANNUAL_RATE_BASIS_POINTS
    interest_minor = (numerator + _ANNUAL_INTEREST_DENOMINATOR // 2) // _ANNUAL_INTEREST_DENOMINATOR
    total_minor = principal_minor + interest_minor
    if total_minor > MAX_MINOR_UNITS:
        raise ValueError("finance_fixed_deposit_principal_invalid")
    return FixedDepositQuote(
        policy_version=_FIXED_DEPOSIT_DEFAULT_VERSION,
        principal_minor=principal_minor,
        currency="KES",
        term_days=_FIXED_DEPOSIT_TERM_DAYS,
        annual_rate_basis_points=_FIXED_DEPOSIT_ANNUAL_RATE_BASIS_POINTS,
        interest_minor=interest_minor,
        maturity_amount_minor=total_minor,
        early_withdrawal_allowed=False,
        maturity_destination="source_wallet",
    )


@dataclass(frozen=True, slots=True)
class FixedDepositRolloverOffer:
    """Disclose a single new sandbox term using all of the old term's proceeds."""

    deposit_id: UUID
    expires_at: datetime
    quote: FixedDepositQuote

    @property
    def digest(self) -> str:
        canonical = json.dumps(
            (
                "uvse-fixed-deposit-rollover-v1",
                str(self.deposit_id),
                self.expires_at.astimezone(UTC).isoformat(timespec="microseconds"),
                self.quote.terms_digest,
            ),
            separators=(",", ":"),
        )
        return sha256(canonical.encode()).hexdigest()
