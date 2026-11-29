"""Read-only report of identities assigned to multiple protected MGR programs."""

import argparse
import json
import os

from sqlalchemy import create_engine, text
from sqlalchemy.engine import URL, make_url
from sqlalchemy.exc import ArgumentError, SQLAlchemyError
from sqlalchemy.orm import Session

from uvse_api.domains.finance.merry_go_round.audit import find_active_merry_go_round_overlaps

_LOCAL_HOSTS = {None, "localhost", "127.0.0.1", "::1"}


def _audit_url(value: str, *, allow_remote_read_only: bool) -> URL:
    url = make_url(value)
    if not url.drivername.startswith("postgresql"):
        raise ValueError("merry_go_round_audit_postgresql_required")
    if url.host not in _LOCAL_HOSTS and not allow_remote_read_only:
        raise ValueError("merry_go_round_audit_remote_database_requires_explicit_flag")
    return url


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--database-url",
        default=os.environ.get("UVSE_FINANCE_AUDIT_DATABASE_URL"),
        help="PostgreSQL URL; defaults to UVSE_FINANCE_AUDIT_DATABASE_URL",
    )
    parser.add_argument(
        "--allow-remote-read-only",
        action="store_true",
        help="allow a non-loopback URL; the session still begins READ ONLY",
    )
    args = parser.parse_args()
    if not args.database_url:
        parser.error("merry_go_round_audit_database_url_required")
    try:
        url = _audit_url(args.database_url, allow_remote_read_only=args.allow_remote_read_only)
    except (ArgumentError, ValueError) as error:
        parser.error(str(error))

    engine = create_engine(url, pool_pre_ping=True)
    try:
        with Session(engine, autoflush=False) as session, session.begin():
            session.execute(text("SET TRANSACTION READ ONLY"))
            findings = find_active_merry_go_round_overlaps(session)
        print(
            json.dumps(
                {
                    "audit": "merry_go_round_active_rotation_overlap",
                    "overlap_count": len(findings),
                    "overlaps": [
                        {
                            "identity_id": str(finding.identity_id),
                            "program_ids": [str(program_id) for program_id in finding.program_ids],
                        }
                        for finding in findings
                    ],
                },
                sort_keys=True,
            )
        )
    except SQLAlchemyError:
        parser.error("merry_go_round_audit_query_failed")
    finally:
        engine.dispose()


if __name__ == "__main__":
    main()
