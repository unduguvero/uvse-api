"""Seed synthetic Greek-themed accounts through the real FastAPI journeys."""

import argparse
import json
import os
from io import BytesIO
from pathlib import Path
from secrets import token_urlsafe
from time import sleep
from urllib.parse import urlparse
from uuid import UUID, uuid4

import pyotp
from fastapi.testclient import TestClient
from PIL import Image, ImageDraw
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from uvse_api.api.journeys import application, transport
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.compliance.contracts import LegalDocumentType
from uvse_api.domains.compliance.service import publish_document
from uvse_api.domains.finance.ledger.models import FinanceJournalBatch
from uvse_api.domains.finance.ledger.service import JournalLine, ensure_account, post_journal
from uvse_api.domains.finance.wallets.models import FinanceWallet
from uvse_api.domains.iam.grants.bootstrap import bootstrap_first_admin
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.mfa.models import MfaFactor
from uvse_api.domains.notifications.delivery.models import EmailDelivery
from uvse_api.domains.organizations.models import GroupPlacementRequest, Membership, Organization
from uvse_api.infrastructure.outbox.service import enqueue
from uvse_api.infrastructure.security.proofs import ProofProtector
from uvse_api.main import create_app

STATE_DIR = Path(__file__).with_name(".state")
OPERATOR_ID = UUID("c0643cc1-9914-4f7f-8b62-2df4555a0ad1")


type ApiObject = dict[str, object]


def _object(value: object) -> ApiObject:
    if not isinstance(value, dict):
        raise RuntimeError("e2e_response_object_expected")
    return value


def _objects(value: object) -> list[ApiObject]:
    if not isinstance(value, list):
        raise RuntimeError("e2e_response_list_expected")
    return [_object(item) for item in value]


def _text(value: ApiObject, key: str) -> str:
    item = value.get(key)
    if not isinstance(item, str):
        raise RuntimeError(f"e2e_response_text_missing:{key}")
    return item


ACCOUNTS = (
    (
        "hera.foundation@example.com",
        "Hera",
        "Foundation",
        "admin",
        "foundation_admin",
        "foundation",
    ),
    ("athena.branch@example.com", "Athena", "Branch", "admin", "branch_admin", "branch"),
    ("apollo.cbo@example.com", "Apollo", "Community", "admin", "cbo_admin", "cbo"),
    ("artemis.group@example.com", "Artemis", "Leader", "admin", "group_leader", "group"),
    ("persephone.member@example.com", "Persephone", "Member", "client", "member", "group"),
    ("hermes.member@example.com", "Hermes", "Member", "client", "member", "cbo"),
)


SANDBOX_EXECUTIVE_ACCOUNTS = (
    ("demeter.chair@example.com", "Demeter", "Chairperson", "chairperson"),
    ("hestia.secretary@example.com", "Hestia", "Secretary", "secretary"),
    ("hephaestus.treasurer@example.com", "Hephaestus", "Treasurer", "treasurer"),
)


def validate_seed_target(
    environment: str,
    database_url: str,
    *,
    finance_sandbox: bool,
    allow_sandbox_seed: bool,
) -> None:
    if any(
        os.environ.get(name)
        for name in ("PGHOSTADDR", "PGSERVICE", "PGSERVICEFILE", "PGSYSCONFDIR")
    ):
        raise SystemExit("Refusing to seed with PostgreSQL routing overrides.")
    try:
        parsed = urlparse(database_url)
        target = parsed.hostname, parsed.port, parsed.path
    except ValueError:
        raise SystemExit("Refusing to seed with an invalid database URL.") from None
    if parsed.scheme != "postgresql+psycopg" or parsed.query or parsed.params or parsed.fragment:
        raise SystemExit("Refusing to seed with an invalid database URL.")
    if finance_sandbox:
        if (
            not allow_sandbox_seed
            or environment != "staging"
            or target != ("postgres", 5432, "/uvse_finance_sandbox")
        ):
            raise SystemExit(
                "Refusing to seed outside the explicitly enabled Finance sandbox Compose database."
            )
        return
    if environment != "local" or target not in {
        ("127.0.0.1", 5546, "/uvse_e2e"),
        ("localhost", 5546, "/uvse_e2e"),
    }:
        raise SystemExit(
            "Refusing to seed: DATABASE_URL must target local 127.0.0.1:5546/uvse_e2e."
        )


def _mail_secret(engine, protector: ProofProtector, resource_id: UUID) -> str:
    with Session(engine) as session:
        delivery = session.scalar(
            select(EmailDelivery)
            .where(EmailDelivery.resource_id == resource_id, EmailDelivery.state == "queued")
            .order_by(EmailDelivery.created_at.desc(), EmailDelivery.id.desc())
            .limit(1)
        )
    if delivery is None or delivery.sealed_payload is None:
        raise RuntimeError("e2e_mail_delivery_not_queued")
    payload = _object(json.loads(protector.open(delivery.sealed_payload, f"email:{delivery.id}")))
    return _text(payload, "secret")


def _checked(response, expected: int) -> ApiObject:
    if response.status_code != expected:
        raise RuntimeError(f"e2e_seed_http_{response.status_code}: {response.text[:500]}")
    if not response.content:
        raise RuntimeError("e2e_json_response_missing")
    return _object(response.json())


def _legal_acceptances(client: TestClient) -> list[dict[str, object]]:
    docs = _objects(_checked(client.get("/api/v1/legal/current"), 200)["documents"])
    return [
        {
            "document_id": _text(doc, "id"),
            "document_type": _text(doc, "document_type"),
            "version": _text(doc, "version"),
            "content_hash": _text(doc, "content_hash"),
            "accepted": True,
        }
        for doc in docs
    ]


def _complete_onboarding(
    client: TestClient,
    engine,
    protector: ProofProtector,
    *,
    email: str,
    password: str,
    audience: str,
    first_name: str,
    last_name: str,
    invitation_proof: str | None = None,
) -> tuple[str, str]:
    base = f"/api/v1/onboarding/{audience}"
    first_admin_resumed = invitation_proof is None
    if first_admin_resumed:
        resumed = _checked(
            client.post(
                "/api/v1/auth/onboarding/resume",
                json={"email": email, "password": password, "audience": audience},
            ),
            200,
        )
        headers = {"Authorization": f"Bearer {_text(resumed, 'access_token')}"}
        _checked(
            client.post(
                base + "/consent",
                headers=headers,
                json={"legal_acceptances": _legal_acceptances(client)},
            ),
            200,
        )
    else:
        registered = _checked(
            client.post(
                "/api/v1/auth/register",
                headers={"Idempotency-Key": token_urlsafe(24)},
                json={
                    "invitation_proof": invitation_proof,
                    "audience": audience,
                    "password": password,
                    "legal_acceptances": _legal_acceptances(client),
                },
            ),
            201,
        )
        headers = {"Authorization": f"Bearer {_text(registered, 'access_token')}"}

    state = _checked(client.get(base + "/state", headers=headers), 200)
    if state["email_verified"] is not True:
        verification = state["verification"]
        if verification is None:
            verification = _checked(client.post(base + "/email-verification", headers=headers), 200)
        challenge_id = UUID(_text(_object(verification), "challenge_id"))
        _checked(
            client.post(
                base + "/email-verification/confirm",
                headers=headers,
                json={
                    "challenge_id": str(challenge_id),
                    "code": _mail_secret(engine, protector, challenge_id),
                },
            ),
            200,
        )
    _checked(
        client.put(
            base + "/profile",
            headers=headers,
            json={
                "first_name": first_name,
                "last_name": last_name,
                "middle_name": None,
                "phone": "+254700000001",
                "expected_revision": 0,
            },
        ),
        200,
    )
    _checked(client.post(base + "/kyc/skip", headers=headers, json={"expected_revision": 0}), 200)
    enrollment = _checked(client.post(base + "/totp/enrollment", headers=headers), 201)
    secret = _text(enrollment, "secret")
    confirmed = _checked(
        client.post(
            base + "/totp/confirm",
            headers=headers,
            json={
                "enrollment_id": _text(enrollment, "enrollment_id"),
                "code": pyotp.TOTP(secret).now(),
            },
        ),
        200,
    )
    _checked(
        client.post(
            base + "/recovery/acknowledge",
            headers=headers,
            json={"bundle_id": _text(confirmed, "bundle_id"), "acknowledged": True},
        ),
        200,
    )
    _checked(
        client.post(
            base + "/wallet-pin",
            headers=headers,
            json={"pin": "123456", "confirmation": "123456"},
        ),
        200,
    )
    summary = _checked(client.get(base + "/summary", headers=headers), 200)
    business = _checked(
        client.post(
            base + "/confirm",
            headers={**headers, "Idempotency-Key": token_urlsafe(24)},
            json={"state_version": summary["state_version"], "confirmed": True},
        ),
        200,
    )
    return secret, _text(business, "access_token")


def _bootstrap_admin(
    engine, client: TestClient, protector: ProofProtector, password: str
) -> tuple[str, str]:
    with Session(engine) as session, session.begin():
        if session.scalar(select(func.count()).select_from(Identity)):
            raise RuntimeError(
                "e2e_database_has_partial_seed; inspect local data before continuing"
            )
        bootstrap_first_admin(
            session,
            email="zeus.platform@example.com",
            password=password,
            operator_id=OPERATOR_ID,
            reason_code="local_e2e_seed",
            request_id=uuid4(),
        )
        for document_type in LegalDocumentType:
            publish_document(
                session,
                document_type=document_type,
                version="local-e2e-1",
                title=f"Local E2E {document_type.value}",
                content=f"Synthetic local E2E content for {document_type.value}. Not legal advice.",
                operator_id=OPERATOR_ID,
                reason_code="local_e2e_seed",
                request_id=uuid4(),
            )
    return _complete_onboarding(
        client,
        engine,
        protector,
        email="zeus.platform@example.com",
        password=password,
        audience="admin",
        first_name="Zeus",
        last_name="Platform",
    )


def _create_organization(
    client: TestClient, headers: dict[str, str], kind: str, name: str, parent_id: str | None
) -> str:
    payload = _checked(
        client.post(
            "/api/v1/admin/organizations",
            headers={**headers, "Idempotency-Key": token_urlsafe(24)},
            json={"kind": kind, "name": name, "parent_id": parent_id},
        ),
        201,
    )
    return _text(payload, "id")


def _invite(
    client: TestClient,
    engine,
    protector: ProofProtector,
    headers: dict[str, str],
    *,
    email: str,
    role: str,
    organization_id: str,
) -> str:
    invitation = _checked(
        client.post(
            "/api/v1/admin/invitations",
            headers={**headers, "Idempotency-Key": token_urlsafe(24)},
            json={
                "recipient_email": email,
                "target_role": role,
                "organization_id": organization_id,
            },
        ),
        201,
    )
    return _mail_secret(engine, protector, UUID(_text(invitation, "id")))


def _appoint_sandbox_executives(
    client: TestClient, engine, *, group_id: str, group_leader_access: str
) -> None:
    for email, _, _, office in SANDBOX_EXECUTIVE_ACCOUNTS:
        with Session(engine) as session:
            membership_id = session.scalar(
                select(Membership.id)
                .join(Identity, Identity.id == Membership.user_id)
                .where(
                    Identity.email == email,
                    Membership.group_id == UUID(group_id),
                    Membership.state == "active",
                )
            )
        if membership_id is None:
            raise RuntimeError("e2e_executive_membership_missing")
        _checked(
            client.put(
                f"/api/v1/admin/community/organizations/{group_id}/executives/{membership_id}",
                headers={
                    "Authorization": f"Bearer {group_leader_access}",
                    "Idempotency-Key": token_urlsafe(24),
                },
                json={"office": office},
            ),
            200,
        )


def _ensure_pending_hermes_group_placement(engine) -> None:
    """Keep one repeatable review item for native Group Leader verification."""
    with Session(engine) as session, session.begin():
        group = session.scalar(
            select(Organization).where(
                Organization.kind == "group", Organization.name == "Ithaca Group"
            )
        )
        if group is None:
            raise RuntimeError("e2e_hermes_group_placement_fixture_unavailable")
        membership = session.scalar(
            select(Membership)
            .join(Identity, Identity.id == Membership.user_id)
            .where(
                Identity.email == "hermes.member@example.com",
                Membership.state == "active",
                Membership.cbo_id == group.parent_id,
            )
            .with_for_update()
        )
        if membership is None:
            raise RuntimeError("e2e_hermes_group_placement_fixture_unavailable")
        if membership.group_id == group.id:
            approved = session.scalar(
                select(GroupPlacementRequest.id).where(
                    GroupPlacementRequest.membership_id == membership.id,
                    GroupPlacementRequest.group_id == group.id,
                    GroupPlacementRequest.state == "approved",
                )
            )
            if approved is None:
                raise RuntimeError("e2e_hermes_group_placement_history_missing")
            return
        if membership.group_id is not None:
            raise RuntimeError("e2e_hermes_group_placement_fixture_scope_conflict")
        existing = session.scalar(
            select(GroupPlacementRequest)
            .where(
                GroupPlacementRequest.membership_id == membership.id,
                GroupPlacementRequest.state == "pending",
            )
            .with_for_update()
        )
        if existing is not None:
            if existing.group_id != group.id:
                raise RuntimeError("e2e_hermes_group_placement_fixture_scope_conflict")
            return
        placement = GroupPlacementRequest(
            membership_id=membership.id,
            user_id=membership.user_id,
            group_id=group.id,
            cbo_id=membership.cbo_id,
        )
        session.add(placement)
        session.flush()
        request_id = uuid4()
        audit = append_audit(
            session,
            actor_type="user",
            actor_id=membership.user_id,
            action="e2e.group_placement_request_seeded",
            resource_type="group_placement_request",
            resource_id=placement.id,
            scope_id=group.id,
            request_id=request_id,
            outcome="success",
            details={"state": "pending", "version": placement.version},
        )
        enqueue(
            session,
            audit=audit,
            event_type="e2e.group_placement_request_seeded",
            resource_type="group_placement_request",
            resource_id=placement.id,
        )


def _ensure_wallet_test_funding(engine) -> int:
    """Credit each current wallet once with a balanced local E2E seed journal."""
    funded_count = 0
    with Session(engine) as session, session.begin():
        funding_account_id = ensure_account(
            session,
            code="e2e:test-funding-cash",
            name="Local E2E test funding asset",
            account_type="asset",
            normal_side="debit",
        )
        wallets = list(
            session.scalars(
                select(FinanceWallet)
                .where(FinanceWallet.state == "active")
                .order_by(FinanceWallet.id)
            )
        )
        for wallet in wallets:
            source_id = wallet.id
            existing = session.scalar(
                select(FinanceJournalBatch.id).where(
                    FinanceJournalBatch.source_type == "e2e.wallet.funding",
                    FinanceJournalBatch.source_id == source_id,
                )
            )
            if existing is not None:
                continue
            audit = append_audit(
                session,
                actor_type="system",
                action="e2e.wallet.funded",
                resource_type="finance_wallet",
                resource_id=wallet.id,
                scope_id=wallet.organization_id,
                request_id=uuid4(),
                outcome="success",
                details={"reason_code": "local_e2e_seed", "state": "funded"},
            )
            post_journal(
                session,
                source_type="e2e.wallet.funding",
                source_id=source_id,
                audit_record_id=audit.id,
                lines=(
                    JournalLine(funding_account_id, "debit", 100_000),
                    JournalLine(wallet.ledger_account_id, "credit", 100_000),
                ),
            )
            funded_count += 1
    return funded_count


def _synthetic_persephone_id_image() -> bytes:
    """Draw a visibly synthetic identity card with no real personal data."""
    with Image.new("RGB", (640, 400), "#f4f0df") as image:
        draw = ImageDraw.Draw(image)
        draw.rounded_rectangle(
            (12, 12, 628, 388), radius=24, fill="#ffffff", outline="#1d593c", width=6
        )
        draw.rectangle((18, 18, 622, 92), fill="#1d593c")
        draw.text((42, 38), "SYNTHETIC E2E TEST DOCUMENT", fill="#ffffff")
        draw.rounded_rectangle(
            (42, 122, 222, 342), radius=10, fill="#e6eadf", outline="#8f927c", width=2
        )
        draw.ellipse((98, 158, 166, 226), fill="#8aa18b")
        draw.rounded_rectangle((75, 234, 189, 323), radius=34, fill="#8aa18b")
        draw.text((252, 144), "PERSEPHONE MEMBER", fill="#173f2e")
        draw.text((252, 198), "NO REAL IDENTITY DATA", fill="#3c453b")
        draw.text((252, 252), "NOT A GOVERNMENT DOCUMENT", fill="#8d3f35")
        draw.text((42, 356), "LOCAL TEST FIXTURE ONLY", fill="#3c453b")
        output = BytesIO()
        image.save(output, format="PNG")
        return output.getvalue()


def _ensure_pending_persephone_kyc(
    client: TestClient, engine, *, password: str, accounts: list[ApiObject]
) -> None:
    """Keep a repeatable encrypted KYC review item using ordinary API auth."""
    account = next(
        item for item in accounts if item.get("email") == "persephone.member@example.com"
    )
    email = _text(account, "email")
    audience = _text(account, "audience")
    with Session(engine) as session:
        while True:
            now = session.scalar(select(func.clock_timestamp()))
            last_counter = session.scalar(
                select(MfaFactor.last_counter)
                .join(Identity, Identity.id == MfaFactor.user_id)
                .where(Identity.email == email)
            )
            if now is None or last_counter is None:
                raise RuntimeError("e2e_persephone_factor_missing")
            counter = int(now.timestamp()) // 30
            if counter > last_counter:
                code = pyotp.TOTP(_text(account, "totp_secret")).at(counter * 30)
                break
            sleep(0.1)
    challenge = _checked(
        client.post(
            "/api/v1/auth/login",
            json={"email": email, "password": password, "audience": audience},
        ),
        200,
    )
    verified = _checked(
        client.post(
            "/api/v1/auth/login/totp",
            json={
                "audience": audience,
                "challenge_token": _text(challenge, "challenge_token"),
                "code": code,
            },
        ),
        200,
    )
    preview = _object(verified["preview"])
    context = next(
        item for item in _objects(preview["contexts"]) if item.get("role") == _text(account, "role")
    )
    signed_in = _checked(
        client.post(
            "/api/v1/auth/login/complete",
            json={
                "audience": audience,
                "proof_token": _text(verified, "proof_token"),
                "context": _object(context["reference"]),
            },
        ),
        200,
    )
    headers = {"Authorization": f"Bearer {_text(signed_in, 'access_token')}"}
    snapshot = _checked(client.get("/api/v1/kyc/client", headers=headers), 200)
    if snapshot.get("status") == "pending_verification" and snapshot.get("documents"):
        return
    _checked(
        client.put(
            f"/api/v1/kyc/client/documents/national_id_front?expected_revision={snapshot['revision']}",
            headers={**headers, "Content-Type": "image/png"},
            content=_synthetic_persephone_id_image(),
        ),
        200,
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--finance-sandbox-state",
        type=Path,
        help="seed the dedicated Finance sandbox using a private, separate state directory",
    )
    arguments = parser.parse_args()
    state_dir = arguments.finance_sandbox_state or STATE_DIR
    finance_sandbox = arguments.finance_sandbox_state is not None
    validate_seed_target(
        os.environ.get("ENVIRONMENT", ""),
        os.environ.get("DATABASE_URL", ""),
        finance_sandbox=finance_sandbox,
        allow_sandbox_seed=os.environ.get("UVSE_FINANCE_SANDBOX_SEED") == "1",
    )
    if not os.environ.get("PROOF_ENCRYPTION_KEY") or not os.environ.get("PROOF_INTEGRITY_KEY"):
        raise SystemExit("Load the selected environment's proof keys before seeding.")
    if finance_sandbox and state_dir.resolve() == STATE_DIR.resolve():
        raise SystemExit("Refusing to seed the Finance sandbox using reusable E2E state.")

    state_dir.mkdir(mode=0o700, exist_ok=True)
    if finance_sandbox and state_dir.stat().st_mode & 0o077:
        raise SystemExit("Finance sandbox state directory must be private (mode 0700).")
    accounts_path = state_dir / "accounts.json"
    fixture_accounts = ACCOUNTS
    if finance_sandbox:
        fixture_accounts += tuple(
            (email, first_name, last_name, "client", "member", "group")
            for email, first_name, last_name, _office in SANDBOX_EXECUTIVE_ACCOUNTS
        )
    if accounts_path.exists():
        with accounts_path.open() as file:
            saved = json.load(file)
        saved_accounts = _objects(saved.get("accounts"))
        required_emails = {"zeus.platform@example.com"} | {
            account[0] for account in fixture_accounts
        }
        saved_emails = {_text(account, "email") for account in saved_accounts}
        with Session(transport.get_engine()) as session:
            active_count = session.scalar(
                select(func.count()).select_from(Identity).where(Identity.status == "active")
            )
        if required_emails <= saved_emails and active_count == len(saved_accounts):
            _ensure_pending_hermes_group_placement(transport.get_engine())
            funded_count = _ensure_wallet_test_funding(transport.get_engine())
            with TestClient(create_app()) as client:
                _ensure_pending_persephone_kyc(
                    client,
                    transport.get_engine(),
                    password=_text(saved, "password"),
                    accounts=_objects(saved["accounts"]),
                )
            print(
                "Greek-themed E2E accounts and reusable Community/KYC review data are ready. "
                f"Funded {funded_count} new wallets with KES 1,000.00."
            )
            return
        raise SystemExit(
            "E2E seed state is partial; inspect the selected local DB and state directory."
        )

    engine = transport.get_engine()
    password = token_urlsafe(24) + "-Greek-E2E"
    encryption_key = os.environ["PROOF_ENCRYPTION_KEY"]
    protector = ProofProtector(encryption_key, os.environ["PROOF_INTEGRITY_KEY"])
    settings = application.get_settings()
    with TestClient(create_app()) as client:
        zeus_secret, zeus_access = _bootstrap_admin(engine, client, protector, password)
        admin_headers = {"Authorization": f"Bearer {zeus_access}"}
        foundation_id = _create_organization(
            client, admin_headers, "foundation", "Olympus Foundation", None
        )
        branch_id = _create_organization(
            client, admin_headers, "branch", "Athena Branch", foundation_id
        )
        cbo_id = _create_organization(client, admin_headers, "cbo", "Delphi Community", branch_id)
        group_id = _create_organization(client, admin_headers, "group", "Ithaca Group", cbo_id)
        organization_ids = {
            "foundation": foundation_id,
            "branch": branch_id,
            "cbo": cbo_id,
            "group": group_id,
        }
        result = [
            {
                "email": "zeus.platform@example.com",
                "first_name": "Zeus",
                "last_name": "Platform",
                "audience": "admin",
                "role": "platform_admin",
                "organization_id": None,
                "totp_secret": zeus_secret,
            }
        ]
        group_leader_access = None
        for email, first_name, last_name, audience, role, scope_kind in fixture_accounts:
            organization_id = organization_ids[scope_kind]
            proof = _invite(
                client,
                engine,
                protector,
                admin_headers,
                email=email,
                role=role,
                organization_id=organization_id,
            )
            secret, access = _complete_onboarding(
                client,
                engine,
                protector,
                email=email,
                password=password,
                audience=audience,
                first_name=first_name,
                last_name=last_name,
                invitation_proof=proof,
            )
            if role == "group_leader":
                group_leader_access = access
            if finance_sandbox and (
                audience == "client" or scope_kind in {"foundation", "branch", "cbo", "group"}
            ):
                _checked(
                    client.get(
                        f"/api/v1/{audience}/finance",
                        headers={"Authorization": f"Bearer {access}"},
                    ),
                    200,
                )
            result.append(
                {
                    "email": email,
                    "first_name": first_name,
                    "last_name": last_name,
                    "audience": audience,
                    "role": role,
                    "organization_id": organization_id,
                    "totp_secret": secret,
                }
            )
        if finance_sandbox:
            if group_leader_access is None:
                raise RuntimeError("e2e_group_leader_session_missing")
            _appoint_sandbox_executives(
                client, engine, group_id=group_id, group_leader_access=group_leader_access
            )
        _ensure_pending_hermes_group_placement(engine)
        credentials = {"password": password, "accounts": result}
        accounts_path.write_text(json.dumps(credentials, indent=2) + "\n")
        accounts_path.chmod(0o600)
        _ensure_pending_persephone_kyc(client, engine, password=password, accounts=result)
    funded_count = _ensure_wallet_test_funding(engine)
    print(
        f"Created {len(result)} active E2E accounts and the Olympus hierarchy in "
        f"{settings.environment} mode. Funded {funded_count} wallets with KES 1,000.00."
    )
    print(f"Local TOTP seeds and sign-in credentials are stored in {accounts_path}.")


if __name__ == "__main__":
    main()
