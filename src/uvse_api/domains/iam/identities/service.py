"""Identity creation and operator-only enforcement; no activation shortcut."""

from typing import Literal
from uuid import UUID

from email_validator import EmailNotValidError, validate_email
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.infrastructure.database.transactions import require_transaction
from uvse_api.infrastructure.outbox.service import enqueue
from uvse_api.infrastructure.safe_data import identifier


class WalletOwnerAdmissionError(ValueError):
    """A new wallet cannot be provisioned for the selected identity."""


class WalletOwnerAdmissionBusy(WalletOwnerAdmissionError):
    """An owner status change is contending with admission."""


def lock_wallet_owner_status(session: Session, *, identity_id: UUID) -> str | None:
    """Hold the current identity status until commit without waiting on a status writer."""
    require_transaction(session)
    try:
        with session.begin_nested():
            return session.scalar(
                select(Identity.status)
                .where(Identity.id == identity_id)
                .with_for_update(read=True, nowait=True)
            )
    except DBAPIError as error:
        if getattr(error.orig, "sqlstate", None) == "55P03":
            raise WalletOwnerAdmissionBusy("finance_wallet_provisioning_busy") from None
        raise


def lock_identity_for_personal_wallet_provisioning(session: Session, *, identity_id: UUID) -> None:
    """Fence first wallet creation against closure without waiting behind other scope locks."""
    if lock_wallet_owner_status(session, identity_id=identity_id) in {None, "closed"}:
        raise WalletOwnerAdmissionError("finance_wallet_owner_unavailable")


def normalize_email(email: str) -> str:
    try:
        validated = validate_email(email.strip(), check_deliverability=False, allow_smtputf8=False)
    except EmailNotValidError:
        raise ValueError("invalid_email") from None
    canonical = validated.ascii_email
    if canonical is None or len(canonical) > 254:
        raise ValueError("invalid_email")
    # Product policy: login identifiers are case-insensitive, including the local part.
    return canonical.lower()


def create_identity(
    session: Session,
    *,
    email: str,
    request_id: UUID,
    actor_type: Literal["user", "operator", "system"] = "system",
    actor_id: UUID | None = None,
) -> Identity:
    require_transaction(session)
    canonical = normalize_email(email)
    session.execute(
        text("SELECT pg_advisory_xact_lock(hashtextextended(:key, 0))"),
        {"key": f"uvse.identity.email:{canonical}"},
    )
    if session.scalar(select(Identity.id).where(Identity.email == canonical)) is not None:
        raise ValueError("identity_exists")
    identity = Identity(email=canonical, status="pending", security_version=1)
    session.add(identity)
    session.flush()
    audit = append_audit(
        session,
        actor_type=actor_type,
        actor_id=actor_id,
        action="identity.created",
        resource_type="identity",
        resource_id=identity.id,
        request_id=request_id,
        outcome="success",
        details={"state": "pending"},
    )
    enqueue(
        session,
        audit=audit,
        event_type=audit.action,
        resource_type="identity",
        resource_id=identity.id,
    )
    return identity


def restrict_identity_by_operator(
    session: Session,
    *,
    identity_id: UUID,
    status: Literal["suspended", "closed"],
    operator_id: UUID,
    reason_code: str,
    request_id: UUID,
) -> None:
    """Trusted operator command; never select the operator identity from HTTP input."""
    require_transaction(session)
    identifier(reason_code, limit=64)
    if status not in {"suspended", "closed"}:
        raise ValueError("invalid_identity_transition")
    identity = session.scalar(
        select(Identity)
        .where(Identity.id == identity_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if identity is None or identity.status == "closed":
        raise ValueError("identity_unavailable")
    previous = identity.status
    identity.status = status
    identity.security_version += 1
    audit = append_audit(
        session,
        actor_type="operator",
        actor_id=operator_id,
        action="identity.restricted",
        resource_type="identity",
        resource_id=identity.id,
        request_id=request_id,
        outcome="success",
        details={
            "state": status,
            "previous_state": previous,
            "reason_code": reason_code,
            "version": identity.security_version,
        },
    )
    enqueue(
        session,
        audit=audit,
        event_type=audit.action,
        resource_type="identity",
        resource_id=identity.id,
    )
