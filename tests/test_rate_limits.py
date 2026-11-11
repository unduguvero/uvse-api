"""Bounded cleanup and concurrent fixed-window decisions on owned PostgreSQL."""

from datetime import timedelta

from sqlalchemy import Engine, func, select
from sqlalchemy.orm import Session

from uvse_api.infrastructure.security.rate_limits import RateLimitBucket, prune_expired_budgets


def test_rate_budget_cleanup_is_bounded_and_preserves_active_windows(pg_engine: Engine) -> None:
    with Session(pg_engine) as session, session.begin():
        clock = session.execute(select(func.clock_timestamp())).scalar_one()
        session.add_all(
            [
                RateLimitBucket(
                    key_digest=str(index) * 64,
                    attempts=2,
                    reset_at=clock + timedelta(minutes=15)
                    if index == 1
                    else clock - timedelta(minutes=1),
                )
                for index in (1, 2, 3)
            ]
        )
    with Session(pg_engine) as session, session.begin():
        assert prune_expired_budgets(session, limit=1) == 1
    with Session(pg_engine) as session, session.begin():
        assert prune_expired_budgets(session, limit=100) == 1
    with Session(pg_engine) as session:
        assert session.scalars(select(RateLimitBucket.key_digest)).all() == ["1" * 64]
