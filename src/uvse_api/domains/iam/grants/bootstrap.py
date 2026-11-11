"""Attributed one-time operator bootstrap, never a public or activated admin signup."""

import argparse
import getpass
import sys
from dataclasses import dataclass
from uuid import UUID, uuid4

from sqlalchemy import text
from sqlalchemy.orm import Session

from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.iam.credentials.passwords import validate_password
from uvse_api.domains.iam.credentials.service import provision_password
from uvse_api.domains.iam.grants.models import BootstrapReservation, PlatformGrant
from uvse_api.domains.iam.identities.service import create_identity, normalize_email
from uvse_api.infrastructure.database.session import get_engine
from uvse_api.infrastructure.database.transactions import require_transaction, unit_of_work
from uvse_api.infrastructure.outbox.service import enqueue
from uvse_api.infrastructure.safe_data import identifier


@dataclass(frozen=True, slots=True)
class BootstrapResult:
    identity_id: UUID
    grant_id: UUID


def bootstrap_first_admin(
    session: Session,
    *,
    email: str,
    password: str,
    operator_id: UUID,
    reason_code: str,
    request_id: UUID,
) -> BootstrapResult:
    require_transaction(session)
    if not isinstance(operator_id, UUID):
        raise ValueError("operator_required")
    identifier(reason_code, limit=64)
    normalize_email(email)
    validate_password(password)
    session.execute(text("SELECT pg_advisory_xact_lock(hashtextextended('uvse.first_admin', 0))"))
    if session.get(BootstrapReservation, 1, populate_existing=True) is not None:
        raise ValueError("bootstrap_spent")
    identity = create_identity(
        session, email=email, request_id=request_id, actor_type="operator", actor_id=operator_id
    )
    provision_password(
        session,
        identity_id=identity.id,
        password=password,
        request_id=request_id,
        actor_type="operator",
        actor_id=operator_id,
    )
    grant = PlatformGrant(user_id=identity.id, status="pending")
    session.add(grant)
    session.flush()
    audit = append_audit(
        session,
        actor_type="operator",
        actor_id=operator_id,
        action="bootstrap.reserved",
        resource_type="platform_grant",
        resource_id=grant.id,
        request_id=request_id,
        outcome="success",
        details={"state": "pending", "reason_code": reason_code},
    )
    session.add(
        BootstrapReservation(id=1, user_id=identity.id, grant_id=grant.id, audit_record_id=audit.id)
    )
    enqueue(
        session,
        audit=audit,
        event_type=audit.action,
        resource_type="platform_grant",
        resource_id=grant.id,
    )
    return BootstrapResult(identity.id, grant.id)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--email", required=True)
    parser.add_argument("--operator-id", type=UUID, required=True)
    parser.add_argument("--reason-code", required=True)
    parser.add_argument("--request-id", type=UUID, default=None)
    args = parser.parse_args()
    if not sys.stdin.isatty():
        parser.error("bootstrap_requires_interactive_terminal")
    # Interactive input keeps passwords out of process argv, shell history and output.
    password = getpass.getpass("Initial password: ")
    confirmation = getpass.getpass("Confirm password: ")
    if password != confirmation:
        parser.error("password_confirmation_mismatch")
    try:
        with unit_of_work(get_engine()) as session:
            result = bootstrap_first_admin(
                session,
                email=args.email,
                password=password,
                operator_id=args.operator_id,
                reason_code=args.reason_code,
                request_id=args.request_id or uuid4(),
            )
    except ValueError as error:
        parser.error(str(error))
    print(f"Pending identity: {result.identity_id}; pending platform grant: {result.grant_id}")
    print(
        "Email verification and all mandatory onboarding gates remain required. No session issued."
    )


if __name__ == "__main__":
    main()
