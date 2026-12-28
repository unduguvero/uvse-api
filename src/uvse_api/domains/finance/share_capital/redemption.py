"""Prove voluntary redemption terms and reserve exact issued lots."""

from dataclasses import dataclass
from datetime import datetime
from typing import Literal
from uuid import UUID

from sqlalchemy import cast, func, select, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Session

from uvse_api.domains.finance.share_capital.policy_models import (
    FinanceShareCapitalIssuerApproval,
    FinanceShareCapitalIssuerTerms,
)
from uvse_api.domains.finance.share_capital.redemption_models import (
    FinanceShareCapitalRedemptionDecision,
    FinanceShareCapitalRedemptionQuote,
    RedemptionLane,
)

type RedemptionState = Literal[
    "quoted",
    "branch_review",
    "foundation_review",
    "funding_pending",
    "rejected",
    "expired",
    "settled",
]


@dataclass(frozen=True, slots=True)
class LotReservation:
    purchase_id: UUID
    units: int


def active_redemption_terms(
    session: Session, *, branch_id: UUID, class_code: str, now: datetime
) -> FinanceShareCapitalIssuerTerms | None:
    return session.scalar(
        select(FinanceShareCapitalIssuerTerms)
        .join(
            FinanceShareCapitalIssuerApproval,
            FinanceShareCapitalIssuerApproval.terms_id == FinanceShareCapitalIssuerTerms.id,
        )
        .where(
            FinanceShareCapitalIssuerTerms.custody_branch_id == branch_id,
            FinanceShareCapitalIssuerTerms.class_code == class_code,
            FinanceShareCapitalIssuerTerms.effective_at <= now,
            FinanceShareCapitalIssuerApproval.approved_at <= now,
        )
        .order_by(FinanceShareCapitalIssuerTerms.version.desc())
        .limit(1)
    )


def select_redemption_lots(
    session: Session,
    *,
    terms: FinanceShareCapitalIssuerTerms,
    holder_id: UUID,
    wallet_id: UUID,
    units: int,
    now: datetime,
) -> tuple[LotReservation, ...]:
    reserved_this_year = session.execute(
        select(func.uvse_capital_redemption_unavailable_in_year(terms.id, holder_id, None, now))
    ).scalar_one()
    if (
        terms.annual_redemption_units is None
        or units + reserved_this_year > terms.annual_redemption_units
    ):
        raise ValueError("capital_redemption_annual_limit")
    available = session.execute(
        text("""
            SELECT purchase_id, uvse_capital_redemption_lot_available(purchase_id, NULL, :now)
            FROM uvse_capital_redemption_proved_lots(:policy, :holder, :wallet, :now)
            WHERE NOT uvse_succession_purchase_held(purchase_id)
            ORDER BY issued_at, purchase_id
        """),
        {"policy": terms.id, "holder": holder_id, "wallet": wallet_id, "now": now},
    ).all()
    if sum(row[1] for row in available) < units + terms.minimum_retained_units:
        raise ValueError("capital_redemption_insufficient_issued_units")
    selected: list[LotReservation] = []
    remaining = units
    for purchase_id, usable in available:
        count = min(remaining, max(usable, 0))
        if count:
            selected.append(LotReservation(purchase_id, count))
            remaining -= count
        if remaining == 0:
            break
    return tuple(sorted(selected, key=lambda lot: lot.purchase_id))


def redemption_quote_digest(
    session: Session, quote: FinanceShareCapitalRedemptionQuote, lots: tuple[LotReservation, ...]
) -> str:
    lot_terms = [[str(lot.purchase_id), lot.units] for lot in lots]
    digest = session.scalar(
        select(
            func.uvse_capital_redemption_quote_digest(
                quote.id,
                quote.issuer_terms_id,
                quote.branch_id,
                quote.holder_id,
                quote.custody_foundation_id,
                quote.membership_id,
                quote.wallet_id,
                quote.units,
                quote.price_minor,
                quote.gross_minor,
                quote.net_minor,
                quote.opened_at,
                quote.expires_at,
                cast(lot_terms, JSONB),
            )
        )
    )
    if not isinstance(digest, str):
        raise ValueError("capital_redemption_evidence_unavailable")
    return digest


def redemption_decisions(
    session: Session, quote_id: UUID
) -> dict[RedemptionLane, FinanceShareCapitalRedemptionDecision]:
    rows = session.scalars(
        select(FinanceShareCapitalRedemptionDecision).where(
            FinanceShareCapitalRedemptionDecision.quote_id == quote_id
        )
    )
    return {row.lane: row for row in rows}


def redemption_state(
    quote: FinanceShareCapitalRedemptionQuote,
    decisions: dict[RedemptionLane, FinanceShareCapitalRedemptionDecision],
    now: datetime,
) -> RedemptionState:
    if any(row.disposition == "rejected" for row in decisions.values()):
        return "rejected"
    if quote.expires_at <= now:
        return "expired"
    if "foundation" in decisions:
        return "funding_pending"
    if "branch" in decisions:
        return "foundation_review"
    return "branch_review" if "holder" in decisions else "quoted"
