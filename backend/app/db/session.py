from collections.abc import Iterator
from functools import lru_cache

from sqlalchemy import Engine, create_engine
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import get_settings


@lru_cache
def get_engine() -> Engine:
    return create_engine(
        get_settings().database_url,
        hide_parameters=True,  # errors go to the log, and the values can be confidential
        pool_pre_ping=True,
        pool_size=5,
        max_overflow=10,
        native_inet_types=False,  # INET and CIDR values are plain strings
        connect_args={"connect_timeout": 5, "options": "-c timezone=UTC -c statement_timeout=30000"},
    )


@lru_cache
def get_sessionmaker() -> sessionmaker[Session]:
    return sessionmaker(get_engine(), expire_on_commit=False)


def get_db() -> Iterator[Session]:
    """Request-scoped session. Callers commit; anything uncommitted is rolled back."""
    with get_sessionmaker()() as session:
        yield session
