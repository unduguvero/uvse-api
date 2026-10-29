"""One caller-owned transaction for command state, audit, outbox and deduplication."""

from collections.abc import Generator
from contextlib import contextmanager

from sqlalchemy import Engine
from sqlalchemy.orm import Session


@contextmanager
def unit_of_work(engine: Engine) -> Generator[Session]:
    with Session(engine, expire_on_commit=False) as session, session.begin():
        yield session


def require_transaction(session: Session) -> None:
    if not session.in_transaction():
        raise RuntimeError("An explicit caller-owned transaction is required")
