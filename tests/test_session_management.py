"""Owned-session paging, exact authority and atomic cross-audience security exit."""

import hashlib
import json
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from secrets import token_urlsafe
from uuid import uuid4

import pytest
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session
from test_invitations import invitation_setup as invitation_setup
from test_refresh import attached, engine_service

from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.domains.iam.contracts import Audience
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.iam.sessions.refresh_models import RefreshFamily, RefreshToken
from uvse_api.domains.iam.sessions.service import resolve_token
from uvse_api.domains.notifications.delivery.models import EmailDelivery
from uvse_api.domains.notifications.delivery.service import SqlEmailQueue


def management(session, case):
    from uvse_api.domains.iam.sessions.management import SessionManagement

    return SessionManagement(session, SqlEmailQueue(session, case.crypto))


def own_row(session, source, **changes):
    values = {
        key: getattr(source, key)
        for key in (
            "user_id",
            "audience",
            "purpose",
            "security_version",
            "created_at",
            "expires_at",
            "membership_id",
            "assignment_id",
            "platform_grant_id",
        )
    }
    values.update(token_digest=hashlib.sha256(token_urlsafe(32).encode()).hexdigest())
    values.update(changes)
    row = IdentitySession(**values)
    session.add(row)
    session.flush()
    return row


@pytest.mark.parametrize("role", ["member", "cbo_admin"])
def test_page_is_bounded_same_owner_audience_business_and_logical_status(
    pg_engine: Engine, invitation_setup, role
):
    administrator, ids, _ = invitation_setup
    with Session(pg_engine) as session, session.begin():
        case, issued, refresh = attached(session, administrator, ids, role)
        actor = resolve_token(
            session, issued.token.get_secret_value(), expected_audience=case.audience
        )
        assert actor is not None
        source = session.get(IdentitySession, actor.session_id)
        family = session.get(RefreshFamily, refresh.family_id)
        assert source is not None and family is not None
        legacy = own_row(session, source)
        expired = own_row(session, source, expires_at=source.created_at + timedelta(microseconds=1))
        revoked = own_row(session, source, revoked_at=datetime.now(UTC))
        obsolete = own_row(session, source, security_version=source.security_version - 1)
        restricted = own_row(
            session,
            source,
            purpose="onboarding",
            membership_id=None,
            assignment_id=None,
            platform_grant_id=None,
        )
        wrong_audience = own_row(
            session, restricted, audience="admin" if case.audience == Audience.CLIENT else "client"
        )
        family.device_id, family.device_label, family.device_platform = (
            uuid4(),
            "My handset",
            "android",
        )
        session.flush()
        service = management(session, case)
        items, cursor = [], None
        while True:
            page = service.list_own(actor, cursor=cursor, limit=2)
            assert len(page.items) <= 2
            items.extend(page.items)
            cursor = page.next_cursor
            if cursor is None:
                break
        actual = {row.session_id: row for row in items}
        assert len(actual) == len(items) and list(actual) == sorted(actual)
        assert (
            restricted.id not in actual
            and wrong_audience.id not in actual
            and administrator.session_id not in actual
        )
        assert actual[legacy.id].family_id is None
        assert actual[expired.id].status == "expired"
        assert actual[revoked.id].status == actual[obsolete.id].status == "revoked"
        assert actual[source.id].device_label == "My handset" and actual[source.id].current
        stamp = family.last_refreshed_at
        # Access expiry is separate: a live logical family remains active.
        target = own_row(session, source)
        source.expires_at = source.created_at + timedelta(microseconds=1)
        target_actor = resolve_token(session, token="x" * 43, expected_audience=case.audience)
        assert target_actor is None
        from uvse_api.domains.iam.contracts import AuthenticatedActor, SessionPurpose

        other = AuthenticatedActor(
            user_id=case.user_id,
            session_id=target.id,
            audience=case.audience,
            purpose=SessionPurpose.BUSINESS,
            expires_at=target.expires_at,
        )
        session.flush()
        page = service.list_own(other)
        assert next(row for row in page.items if row.session_id == source.id).status == "active"
        assert family.last_refreshed_at == stamp
        for arbitrary_cursor in (uuid4(), administrator.session_id, restricted.id):
            after = service.list_own(other, cursor=arbitrary_cursor)
            assert [row.session_id for row in after.items] == [
                row.session_id for row in page.items if row.session_id > arbitrary_cursor
            ]
        family.idle_expires_at = family.created_at + timedelta(microseconds=1)
        session.flush()
        assert (
            next(row for row in service.list_own(other).items if row.session_id == source.id).status
            == "expired"
        )
        family.revoked_at, family.revocation_reason = datetime.now(UTC), "user_revoked"
        session.flush()
        assert (
            next(row for row in service.list_own(other).items if row.session_id == source.id).status
            == "revoked"
        )
        for limit in (0, 101, True):
            with pytest.raises(ValueError):
                service.list_own(other, limit=limit)


def test_management_rejects_restricted_target_stale_actor_and_preserves_other_business_session(
    pg_engine: Engine, invitation_setup
):
    administrator, ids, _ = invitation_setup
    with Session(pg_engine) as session, session.begin():
        case, issued, refresh = attached(session, administrator, ids)
        actor = resolve_token(
            session, issued.token.get_secret_value(), expected_audience=case.audience
        )
        assert actor is not None
        source = session.get(IdentitySession, actor.session_id)
        assert source is not None
        target = own_row(session, source)
        restricted = own_row(session, source, purpose="activation_recovery", membership_id=None)
        service = management(session, case)
        for target_id in (restricted.id, administrator.session_id, uuid4()):
            with pytest.raises(PermissionError):
                service.revoke_own(actor, session_id=target_id, request_id=uuid4())
        assert service.revoke_own(actor, session_id=target.id, request_id=uuid4())
        assert not service.revoke_own(actor, session_id=target.id, request_id=uuid4())
        assert resolve_token(
            session, issued.token.get_secret_value(), expected_audience=case.audience
        )
        for operation in (
            lambda: service.list_own(replace(actor, credential_generation=2)),
            lambda: service.logout_all(replace(actor, credential_generation=2), request_id=uuid4()),
        ):
            with pytest.raises(PermissionError):
                operation()


@pytest.mark.parametrize("role", ["member", "cbo_admin"])
def test_logout_all_crosses_audiences_purposes_once_preserves_other_identity_and_lineage(
    pg_engine: Engine, invitation_setup, role
):
    administrator, ids, _ = invitation_setup
    with Session(pg_engine) as session, session.begin():
        case, issued, refresh = attached(session, administrator, ids, role)
        actor = resolve_token(
            session, issued.token.get_secret_value(), expected_audience=case.audience
        )
        assert actor is not None
        source = session.get(IdentitySession, actor.session_id)
        identity = session.get(Identity, case.user_id)
        assert source is not None and identity is not None
        for audience in ("client", "admin"):
            for purpose in ("onboarding", "activation_recovery"):
                own_row(
                    session,
                    source,
                    audience=audience,
                    purpose=purpose,
                    membership_id=None,
                    assignment_id=None,
                    platform_grant_id=None,
                )
        before = identity.security_version
        tokens = len(list(session.scalars(select(RefreshToken))))
        before_notices = set(session.scalars(select(EmailDelivery.id)))
        management(session, case).logout_all(actor, request_id=uuid4())
        assert identity.security_version == before + 1
        assert all(
            row.revoked_at is not None
            for row in session.scalars(
                select(IdentitySession).where(IdentitySession.user_id == case.user_id)
            )
        )
        assert all(
            row.revoked_at is not None
            for row in session.scalars(
                select(RefreshFamily).where(RefreshFamily.user_id == case.user_id)
            )
        )
        assert len(list(session.scalars(select(RefreshToken)))) == tokens
        foreign = session.get(IdentitySession, administrator.session_id)
        assert foreign is not None and foreign.revoked_at is None
        effects = list(
            session.scalars(
                select(AuditRecord).where(AuditRecord.action == "sessions.logged_out_all")
            )
        )
        assert len(effects) == 1 and effects[0].resource_id == case.user_id
        notices = list(
            session.scalars(
                select(EmailDelivery).where(
                    EmailDelivery.resource_type == "identity",
                    EmailDelivery.resource_id == case.user_id,
                )
            )
        )
        new_notices = [row for row in notices if row.id not in before_notices]
        assert len(new_notices) == 1
        notice = new_notices[0]
        payload = json.loads(case.crypto.open(notice.sealed_payload or "", f"email:{notice.id}"))
        assert payload == {"recipient": identity.email, "notice_kind": "sessions.logged_out_all"}
        assert identity.email not in (notice.sealed_payload or "")
        assert effects[0].resource_type == "identity"
        with pytest.raises(PermissionError):
            management(session, case).logout_all(actor, request_id=uuid4())
        assert identity.security_version == before + 1


@pytest.mark.parametrize("effect", ["append_audit", "enqueue", "notice"])
def test_logout_all_mandatory_effect_failure_rolls_back_when_caught_and_outer_commits(
    pg_engine: Engine, invitation_setup, monkeypatch: pytest.MonkeyPatch, effect
):
    import uvse_api.domains.iam.sessions.management as module

    administrator, ids, _ = invitation_setup
    with Session(pg_engine) as session, session.begin():
        case, issued, refresh = attached(session, administrator, ids)
        actor = resolve_token(
            session, issued.token.get_secret_value(), expected_audience=case.audience
        )
        assert actor is not None
        identity = session.get(Identity, case.user_id)
        assert identity is not None
        before = identity.security_version

        def fail(*args, **kwargs):
            raise RuntimeError("mandatory failure")

        if effect == "notice":
            monkeypatch.setattr(SqlEmailQueue, "enqueue_notice", fail)
        else:
            monkeypatch.setattr(module, effect, fail)
        with pytest.raises(RuntimeError):
            management(session, case).logout_all(actor, request_id=uuid4())
    with Session(pg_engine) as session:
        identity = session.get(Identity, case.user_id)
        source = session.get(IdentitySession, actor.session_id)
        family = session.get(RefreshFamily, refresh.family_id)
        assert identity is not None and identity.security_version == before
        assert source is not None and source.revoked_at is None
        assert family is not None and family.revoked_at is None


@pytest.mark.parametrize(
    "mutation",
    [
        "legal_new",
        "legal_unavailable",
        "membership_revoked",
        "membership_expired",
        "ancestor_inactive",
        "assignment_revoked",
        "assignment_expired",
    ],
)
def test_self_security_survives_current_legal_and_selected_authority_changes(
    pg_engine: Engine, invitation_setup, mutation
):
    from uvse_api.domains.compliance.contracts import LegalDocumentType
    from uvse_api.domains.compliance.models import CurrentLegal
    from uvse_api.domains.compliance.service import publish_document
    from uvse_api.domains.organizations.models import AdminAssignment, Membership, Organization

    administrator, ids, _ = invitation_setup
    with Session(pg_engine) as session, session.begin():
        case, issued, refresh = attached(
            session,
            administrator,
            ids,
            "cbo_admin" if mutation.startswith("assignment") else "member",
        )
        actor = resolve_token(
            session, issued.token.get_secret_value(), expected_audience=case.audience
        )
        assert actor is not None
        source = session.get(IdentitySession, actor.session_id)
        assert source is not None
        target = own_row(session, source)
        if mutation == "legal_new":
            publish_document(
                session,
                document_type=LegalDocumentType.PRIVACY_POLICY,
                version="new",
                title="New privacy",
                content="New legal content",
                operator_id=administrator.user_id,
                reason_code="test_fixture",
                request_id=uuid4(),
            )
        elif mutation == "legal_unavailable":
            for row in session.scalars(select(CurrentLegal)):
                session.delete(row)
        elif mutation == "ancestor_inactive":
            organization = session.get(Organization, ids[0])
            assert organization is not None
            organization.state = "inactive"
        else:
            authority = session.get(
                AdminAssignment if mutation.startswith("assignment") else Membership,
                case.context.id,
            )
            assert authority is not None
            if mutation.endswith("expired"):
                authority.expires_at = datetime.now(UTC) - timedelta(microseconds=1)
            else:
                authority.state, authority.revoked_at = "revoked", datetime.now(UTC)
        session.flush()
        try:
            from uvse_api.domains.iam.sessions.refresh_contracts import RefreshDenied

            result = engine_service(session, case).rotate(
                token=refresh.refresh_token.get_secret_value(),
                audience=case.audience,
                request_id=uuid4(),
            )
            assert isinstance(result, RefreshDenied)
        except PermissionError:
            pass
        service = management(session, case)
        assert service.list_own(actor).items
        assert service.revoke_own(actor, session_id=target.id, request_id=uuid4())
        service.logout_all(actor, request_id=uuid4())


@pytest.mark.parametrize(
    "mutation",
    [
        "digest",
        "generation",
        "security_version",
        "source_created",
        "family_deadline",
        "family_generation",
        "unrevoke_source",
        "unrevoke_family",
    ],
)
def test_logout_all_final_effect_cannot_change_original_source_except_intended_transition(
    pg_engine: Engine, invitation_setup, monkeypatch: pytest.MonkeyPatch, mutation
):
    import uvse_api.domains.iam.sessions.management as module

    administrator, ids, _ = invitation_setup
    with Session(pg_engine) as session, session.begin():
        case, issued, refresh = attached(session, administrator, ids)
        actor = resolve_token(
            session, issued.token.get_secret_value(), expected_audience=case.audience
        )
        assert actor is not None
        identity = session.get(Identity, case.user_id)
        assert identity is not None
        version = identity.security_version
        original = module.enqueue

        def alter(*args, **kwargs):
            event = original(*args, **kwargs)
            source = session.get(IdentitySession, actor.session_id)
            family = session.get(RefreshFamily, refresh.family_id)
            assert source is not None and family is not None
            if mutation == "digest":
                source.token_digest = "b" * 64
            elif mutation == "generation":
                source.credential_generation += 1
            elif mutation == "security_version":
                current_identity = session.get(Identity, case.user_id)
                assert current_identity is not None
                current_identity.security_version += 1
            elif mutation == "source_created":
                source.created_at -= timedelta(seconds=1)
            elif mutation == "family_deadline":
                family.idle_expires_at += timedelta(seconds=1)
            elif mutation == "family_generation":
                family.version += 1
            elif mutation == "unrevoke_source":
                source.revoked_at = None
            else:
                family.revoked_at = family.revocation_reason = None
            session.flush()
            return event

        monkeypatch.setattr(module, "enqueue", alter)
        with pytest.raises(PermissionError):
            management(session, case).logout_all(actor, request_id=uuid4())
    with Session(pg_engine) as session:
        identity = session.get(Identity, case.user_id)
        source = session.get(IdentitySession, actor.session_id)
        family = session.get(RefreshFamily, refresh.family_id)
        assert identity is not None and identity.security_version == version
        assert (
            source is not None and source.revoked_at is None and source.credential_generation == 1
        )
        assert family is not None and family.revoked_at is None and family.version == 1
        assert not list(
            session.scalars(
                select(AuditRecord).where(AuditRecord.action == "sessions.logged_out_all")
            )
        )


@pytest.mark.parametrize("operation", ["list", "revoke", "logout_all"])
def test_real_rotation_rejects_retained_generation_for_every_management_operation(
    pg_engine: Engine, invitation_setup, operation
):
    administrator, ids, _ = invitation_setup
    with Session(pg_engine) as session, session.begin():
        case, issued, refresh = attached(session, administrator, ids)
        actor = resolve_token(
            session, issued.token.get_secret_value(), expected_audience=case.audience
        )
        assert actor is not None
        engine_service(session, case).rotate(
            token=refresh.refresh_token.get_secret_value(),
            audience=case.audience,
            request_id=uuid4(),
        )
        service = management(session, case)
        with pytest.raises(PermissionError):
            if operation == "list":
                service.list_own(actor)
            elif operation == "revoke":
                service.revoke_own(actor, session_id=actor.session_id, request_id=uuid4())
            else:
                service.logout_all(actor, request_id=uuid4())


def test_historical_revoked_target_with_unmarked_family_closes_once_without_deleting_lineage(
    pg_engine: Engine, invitation_setup
):
    from uvse_api.domains.iam.contracts import AuthenticatedActor

    administrator, ids, _ = invitation_setup
    with Session(pg_engine) as session, session.begin():
        case, issued, refresh = attached(session, administrator, ids)
        target = session.get(IdentitySession, issued.session_id)
        assert target is not None
        source = own_row(session, target)
        actor = AuthenticatedActor(
            user_id=source.user_id,
            session_id=source.id,
            audience=Audience(source.audience),
            expires_at=source.expires_at,
        )
        target.revoked_at = datetime.now(UTC)
        session.flush()
        service = management(session, case)
        assert service.revoke_own(actor, session_id=target.id, request_id=uuid4())
        assert not service.revoke_own(actor, session_id=target.id, request_id=uuid4())
        family = session.get(RefreshFamily, refresh.family_id)
        assert family is not None and family.revoked_at is not None
        assert (
            len(
                list(
                    session.scalars(
                        select(AuditRecord).where(
                            AuditRecord.action == "sessions.revoked",
                            AuditRecord.resource_id == target.id,
                        )
                    )
                )
            )
            == 1
        )
        assert list(
            session.scalars(select(RefreshToken).where(RefreshToken.family_id == family.id))
        )


def test_logout_all_invalidates_actual_unconsumed_login_proof_and_setup_session(
    pg_engine: Engine, invitation_setup
):
    from test_returning_login import returning_case

    from uvse_api.domains.iam.authentication.service import LoginChallengeService
    from uvse_api.domains.iam.sessions.service import issue_onboarding_session

    administrator, ids, _ = invitation_setup
    with Session(pg_engine) as session, session.begin():
        case = returning_case(session, administrator, ids)
        challenges = LoginChallengeService(session, case.crypto)
        assert challenges.inspect(token=case.token, audience=case.audience).user_id == case.user_id
        # The activation fixture deliberately omits initial issuance. Give this
        # proof test a persisted legacy business bearer with its real membership.
        previous = session.scalars(
            select(IdentitySession).where(IdentitySession.user_id == case.user_id)
        ).first()
        identity = session.get(Identity, case.user_id)
        assert previous is not None and identity is not None
        secret, clock = token_urlsafe(32), datetime.now(UTC)
        own_row(
            session,
            previous,
            purpose="business",
            security_version=identity.security_version,
            membership_id=case.context.id,
            revoked_at=None,
            created_at=clock,
            expires_at=clock + timedelta(minutes=15),
            token_digest=hashlib.sha256(secret.encode()).hexdigest(),
        )
        actor = resolve_token(session, secret, expected_audience=case.audience)
        assert actor is not None
        setup = issue_onboarding_session(
            session, user_id=case.user_id, audience=case.audience, request_id=uuid4()
        )
        assert resolve_token(
            session, setup.token.get_secret_value(), expected_audience=case.audience
        )
        management(session, case).logout_all(actor, request_id=uuid4())
        with pytest.raises(PermissionError):
            challenges.inspect(token=case.token, audience=case.audience)
        assert (
            resolve_token(session, setup.token.get_secret_value(), expected_audience=case.audience)
            is None
        )


def test_logout_all_invalidates_actual_outstanding_completion_recovery(pg_engine: Engine):
    from cryptography.fernet import Fernet
    from test_completion_recovery import begin, completed

    from uvse_api.domains.iam.contracts import AuthenticatedActor
    from uvse_api.domains.iam.onboarding.completion_recovery import lock_recovery_subject
    from uvse_api.domains.iam.sessions.management import SessionManagement
    from uvse_api.infrastructure.security.proofs import ProofProtector

    protector = ProofProtector(Fernet.generate_key().decode(), "d" * 64)
    with Session(pg_engine) as session, session.begin():
        receipt, original, _, business_id = completed(session, protector)
        service, _, recovery, recovery_actor = begin(session, protector, original)
        lock_recovery_subject(session, recovery_actor, authority=service.authority)
        business = session.get(IdentitySession, business_id)
        assert business is not None
        actor = AuthenticatedActor(
            user_id=business.user_id,
            session_id=business.id,
            audience=Audience.ADMIN,
            expires_at=business.expires_at,
        )
        SessionManagement(session, SqlEmailQueue(session, protector)).logout_all(
            actor, request_id=uuid4()
        )
        with pytest.raises(PermissionError):
            lock_recovery_subject(session, recovery_actor, authority=service.authority)
        assert (
            resolve_token(
                session, recovery.token.get_secret_value(), expected_audience=Audience.ADMIN
            )
            is None
        )
