"""Trusted password provisioning and verification primitives, without session issuance."""

from functools import lru_cache
from secrets import token_urlsafe
from typing import Literal
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.iam.credentials.models import PasswordCredential
from uvse_api.domains.iam.credentials.passwords import hash_password, verify_password
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.identities.service import normalize_email
from uvse_api.infrastructure.database.transactions import require_transaction
from uvse_api.infrastructure.outbox.service import enqueue


def provision_password(
    session: Session,
    *,
    identity_id: UUID,
    password: str,
    request_id: UUID,
    actor_type: Literal["user", "operator", "system"] = "system",
    actor_id: UUID | None = None,
) -> None:
    """Registration/bootstrap only. Password replacement needs a separate proved workflow."""
    require_transaction(session)
    identity = session.scalar(
        select(Identity)
        .where(Identity.id == identity_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if identity is None or identity.status != "pending":
        raise ValueError("identity_unavailable")
    if session.get(PasswordCredential, identity_id) is not None:
        raise ValueError("credential_exists")
    encoded = hash_password(password)
    session.add(PasswordCredential(user_id=identity_id, password_hash=encoded))
    identity.security_version += 1
    audit = append_audit(
        session,
        actor_type=actor_type,
        actor_id=actor_id,
        action="credential.provisioned",
        resource_type="identity",
        resource_id=identity_id,
        request_id=request_id,
        outcome="success",
        details={"version": identity.security_version},
    )
    enqueue(
        session,
        audit=audit,
        event_type=audit.action,
        resource_type="identity",
        resource_id=identity_id,
    )


@lru_cache(maxsize=1)
def _dummy_hash() -> str:
    return hash_password(token_urlsafe(32))


def verify_identity_password(
    session: Session, *, email: str, password: str, closed_identity: bool = False
) -> UUID | None:
    """Internal proof check. Login must additionally rate-limit, audit and verify TOTP."""
    try:
        canonical = normalize_email(email)
    except ValueError:
        verify_password(_dummy_hash(), password)
        return None
    row = session.execute(
        select(Identity, PasswordCredential)
        .join(PasswordCredential, PasswordCredential.user_id == Identity.id)
        .where(Identity.email == canonical)
        .execution_options(populate_existing=True)
    ).one_or_none()
    if row is None:
        verify_password(_dummy_hash(), password)
        return None
    identity, credential = row
    valid = verify_password(credential.password_hash, password)
    allowed_statuses = {"closed"} if closed_identity else {"pending", "active"}
    return identity.id if valid and identity.status in allowed_statuses else None
