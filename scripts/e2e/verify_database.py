"""Exercise seeded password/TOTP, workspace, refresh, inbox, audit and KYC reads."""

import json
import os
from pathlib import Path
from time import sleep
from urllib.error import HTTPError
from urllib.parse import urlencode, urlparse
from urllib.request import Request, urlopen

import pyotp
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from uvse_api.api.journeys.transport import get_engine
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.mfa.models import MfaFactor

API_ORIGIN = "http://127.0.0.1:8100"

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


def _request(
    path: str,
    *,
    method: str = "GET",
    body: ApiObject | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, ApiObject | None, str]:
    request_headers = {"Accept": "application/json", **(headers or {})}
    data = None if body is None else json.dumps(body).encode()
    if data is not None:
        request_headers["Content-Type"] = "application/json"
    request = Request(API_ORIGIN + path, data=data, headers=request_headers, method=method)
    try:
        with urlopen(request, timeout=10) as response:
            raw, status = response.read(), response.status
    except HTTPError as error:
        raw, status = error.read(), error.code
    parsed = _object(json.loads(raw)) if raw else None
    return status, parsed, raw.decode(errors="replace")


def _expect(status: int, expected: int, body: ApiObject | None, text: str) -> ApiObject:
    if status != expected or body is None:
        raise RuntimeError(f"e2e_http_{status}_expected_{expected}: {text[:500]}")
    return body


def _require_local_database() -> None:
    parsed = urlparse(os.environ.get("DATABASE_URL", ""))
    if (
        os.environ.get("ENVIRONMENT") != "local"
        or parsed.hostname not in {"127.0.0.1", "localhost"}
        or parsed.port != 5546
        or parsed.path != "/uvse_e2e"
    ):
        raise SystemExit("Refusing E2E verification outside local 127.0.0.1:5546/uvse_e2e.")


def _fresh_totp(engine, account: ApiObject) -> str:
    with Session(engine) as session:
        while True:
            now = session.scalar(select(func.clock_timestamp()))
            last_counter = session.scalar(
                select(MfaFactor.last_counter)
                .join(Identity, Identity.id == MfaFactor.user_id)
                .where(Identity.email == _text(account, "email"))
            )
            if now is None or last_counter is None:
                raise RuntimeError("e2e_account_factor_missing")
            counter = int(now.timestamp()) // 30
            if counter > last_counter:
                return pyotp.TOTP(_text(account, "totp_secret")).at(counter * 30)
            sleep(0.1)


def main() -> None:
    _require_local_database()
    state_path = Path(__file__).with_name(".state") / "accounts.json"
    if not state_path.is_file():
        raise SystemExit("Run scripts/e2e/seed_database.py first.")
    credentials = _object(json.loads(state_path.read_text()))
    engine = get_engine()
    successful = 0
    group_scope_id = next(
        _text(account, "organization_id")
        for account in _objects(credentials["accounts"])
        if account.get("role") == "group_leader"
    )
    for account in _objects(credentials["accounts"]):
        audience = _text(account, "audience")
        expected_role = _text(account, "role")
        code = _fresh_totp(engine, account)
        status, started, text = _request(
            "/api/v1/auth/login",
            method="POST",
            body={
                "email": _text(account, "email"),
                "password": _text(credentials, "password"),
                "audience": audience,
            },
        )
        challenge = _expect(status, 200, started, text)
        status, verified, text = _request(
            "/api/v1/auth/login/totp",
            method="POST",
            body={
                "audience": audience,
                "challenge_token": _text(challenge, "challenge_token"),
                "code": code,
            },
        )
        proof = _expect(status, 200, verified, text)
        preview = _object(proof["preview"])
        selected = next(
            (item for item in _objects(preview["contexts"]) if item.get("role") == expected_role),
            None,
        )
        if selected is None:
            raise RuntimeError("e2e_expected_workspace_missing")
        status, logged_in, text = _request(
            "/api/v1/auth/login/complete",
            method="POST",
            body={
                "audience": audience,
                "proof_token": _text(proof, "proof_token"),
                "context": _object(selected["reference"]),
            },
        )
        session = _expect(status, 200, logged_in, text)
        assert _text(session, "role") == expected_role
        headers = {"Authorization": f"Bearer {_text(session, 'access_token')}"}

        if audience == "client":
            paths = (
                "/api/v1/client/home",
                "/api/v1/client/community",
                "/api/v1/client/notifications",
            )
            expected = 200
        else:
            paths = ("/api/v1/admin/workspace", "/api/v1/admin/notifications")
            expected = 200
        for path in paths:
            status, body, text = _request(path, headers=headers)
            _expect(status, expected, body, text)

        organization_id = account.get("organization_id")
        if audience == "admin" and isinstance(organization_id, str):
            query = urlencode({"organization_id": organization_id})
            allowed = expected_role != "group_leader"
            scoped_expected = 200 if allowed else 403
            for path in ("/api/v1/admin/audit", "/api/v1/admin/kyc/pending"):
                scoped_query = query
                if path.endswith("/admin/kyc/pending") and allowed:
                    scoped_query = urlencode({"organization_id": group_scope_id})
                status, body, text = _request(path + "?" + scoped_query, headers=headers)
                checked_body = _expect(status, scoped_expected, body, text)
                if path.endswith("/admin/kyc/pending") and allowed:
                    with Session(engine) as database:
                        persephone_id = database.scalar(
                            select(Identity.id).where(
                                Identity.email == "persephone.member@example.com"
                            )
                        )
                    if persephone_id is None or str(persephone_id) not in {
                        _text(case, "subject_id") for case in _objects(checked_body["cases"])
                    }:
                        raise RuntimeError("e2e_scoped_kyc_fixture_missing")

        query = urlencode({"audience": audience})
        status, sessions, text = _request(
            "/api/v1/auth/sessions?" + query,
            headers=headers,
        )
        _expect(status, 200, sessions, text)
        status, refreshed, text = _request(
            "/api/v1/auth/refresh",
            method="POST",
            body={
                "audience": audience,
                "refresh_token": _text(session, "refresh_token"),
            },
        )
        _expect(status, 200, refreshed, text)
        successful += 1
    print(
        f"Verified password/TOTP, workspace, refresh, inbox and scoped read flows for {successful} accounts."
    )


if __name__ == "__main__":
    main()
