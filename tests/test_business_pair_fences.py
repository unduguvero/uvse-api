"""Late SQL effects must not retain a broken pair when the caller catches denial."""

from datetime import timedelta
from uuid import uuid4

import pytest
from sqlalchemy import Engine, select, text
from sqlalchemy.orm import Session
from test_invitations import invitation_setup as invitation_setup
from test_refresh import attached
from test_returning_login import returning_case, returning_service

from uvse_api.domains.iam.authentication.models import LoginChallenge
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.iam.sessions.refresh_models import RefreshFamily, RefreshToken
from uvse_api.domains.iam.sessions.service import _clock, resolve_token, revoke_own_session


@pytest.mark.parametrize("mutation", ["access", "refresh", "proof"])
def test_final_login_consumption_effect_cannot_change_returned_credentials_or_proof(
    pg_engine: Engine, invitation_setup, monkeypatch: pytest.MonkeyPatch, mutation: str
):
    import uvse_api.domains.iam.authentication.service as module

    administrator, ids, _ = invitation_setup
    with Session(pg_engine) as session, session.begin():
        case = returning_case(session, administrator, ids)
        original = module.enqueue

        def mutate(current, **kwargs):
            result = original(current, **kwargs)
            if kwargs["event_type"] == "login.consumed":
                if mutation == "access":
                    current.execute(
                        text(
                            "UPDATE uvse_session SET token_digest=:digest WHERE user_id=:id AND purpose='business'"
                        ),
                        {"digest": "d" * 64, "id": case.user_id},
                    )
                elif mutation == "refresh":
                    current.execute(
                        text("UPDATE uvse_refresh_token SET token_digest=:digest"),
                        {"digest": "e" * 64},
                    )
                else:
                    current.execute(
                        text(
                            "UPDATE uvse_mfa_session_proof SET verified_at=verified_at-interval '1 second' WHERE session_id IN (SELECT id FROM uvse_session WHERE purpose='business')"
                        )
                    )
            return result

        monkeypatch.setattr(module, "enqueue", mutate)
        with pytest.raises(PermissionError):
            returning_service(session, case).complete(
                token=case.token, audience=case.audience, context=case.context, request_id=uuid4()
            )
        assert list(session.scalars(select(RefreshFamily))) == []
        assert list(session.scalars(select(RefreshToken))) == []
        assert (
            session.scalar(
                select(LoginChallenge.status).where(LoginChallenge.user_id == case.user_id)
            )
            == "proved"
        )


def test_logout_effect_crossing_real_family_deadline_rolls_back_even_on_caught_denial(
    pg_engine: Engine, invitation_setup, monkeypatch: pytest.MonkeyPatch
):
    import uvse_api.domains.iam.sessions.service as module

    administrator, ids, _ = invitation_setup
    with Session(pg_engine) as session, session.begin():
        case, issued, refresh = attached(session, administrator, ids)
        family = session.get(RefreshFamily, refresh.family_id)
        assert family is not None
        family.idle_expires_at = _clock(session) + timedelta(seconds=0.3)
        session.flush()
        actor = resolve_token(
            session, issued.token.get_secret_value(), expected_audience=case.audience
        )
        assert actor is not None
        original = module.enqueue

        def delay(current, **kwargs):
            result = original(current, **kwargs)
            current.execute(text("SELECT pg_sleep(0.4)"))
            return result

        monkeypatch.setattr(module, "enqueue", delay)
        with pytest.raises(PermissionError):
            revoke_own_session(session, actor, session_id=actor.session_id, request_id=uuid4())
        session.refresh(family)
        record = session.get(IdentitySession, actor.session_id, populate_existing=True)
        assert family.revoked_at is None and record is not None and record.revoked_at is None
