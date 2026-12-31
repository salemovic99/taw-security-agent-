import os
from pathlib import Path

# Set before any application module reads the settings.
os.environ.update(
    APP_ENV="test",
    AUTH_MODE="dev",
    PUBLIC_URL="http://testserver",
    ORGANIZATION_CODE="TAWABEL",
    DB_PASSWORD="unused",
    REDIS_PASSWORD="unused",
)

import fakeredis
import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, make_url
from sqlalchemy.orm import Session

from app import cli
from app.api.ai import get_ai_queue, get_document_queue
from app.api.integrations import get_sync_queue
from app.api.operations import get_report_queue
from app.api.policies import get_analysis_queue
from app.db.session import get_db
from app.main import create_app
from app.services.sessions import SessionStore, get_session_store

BACKEND = Path(__file__).parent.parent


@pytest.fixture(scope="session")
def alembic_config():
    raw = os.environ.get("TEST_DATABASE_URL")
    if not raw:
        pytest.skip("TEST_DATABASE_URL is not set")
    url = make_url(raw)
    if not (url.database or "").endswith("_test"):
        pytest.exit("TEST_DATABASE_URL must name a database ending in _test: the tests drop its tables")
    config = Config(str(BACKEND / "alembic.ini"))
    config.attributes["url"] = url
    return config


@pytest.fixture(scope="session")
def engine(alembic_config):
    # Down and up again also proves that the downgrade is complete.
    command.upgrade(alembic_config, "head")
    command.downgrade(alembic_config, "base")
    command.upgrade(alembic_config, "head")
    engine = create_engine(alembic_config.attributes["url"], native_inet_types=False)
    yield engine
    engine.dispose()


@pytest.fixture
def db(engine):
    """Everything a test does, including commits, is rolled back afterwards."""
    with engine.connect() as connection:
        outer = connection.begin()
        with Session(connection, join_transaction_mode="create_savepoint", expire_on_commit=False) as session:
            yield session
        outer.rollback()


@pytest.fixture
def sessions():
    return SessionStore(fakeredis.FakeRedis(), idle_seconds=1800, absolute_seconds=28800)


@pytest.fixture
def seeded(db):
    cli.seed_dev(db)
    db.commit()
    return db


@pytest.fixture
def queued():
    """Ids of integrations, sites, AI runs and reports for which the API requested a job."""
    return []


@pytest.fixture
def login(seeded, sessions, queued):
    """login("administrator") returns a client signed in as that synthetic user."""
    app = create_app()

    def request_session():
        try:
            yield seeded
        finally:
            seeded.rollback()  # like a real request: what was not committed is lost

    app.dependency_overrides[get_db] = request_session
    app.dependency_overrides[get_sync_queue] = lambda: queued.append
    app.dependency_overrides[get_analysis_queue] = lambda: queued.append
    app.dependency_overrides[get_ai_queue] = lambda: queued.append
    app.dependency_overrides[get_report_queue] = lambda: queued.append
    app.dependency_overrides[get_document_queue] = lambda: lambda: queued.append("documents")
    app.dependency_overrides[get_session_store] = lambda: sessions

    def sign_in(role: str) -> TestClient:
        client = TestClient(app)
        response = client.post(
            "/api/v1/auth/dev-login", json={"email": f"{role.replace('_', '.')}@example.test"}
        )
        assert response.status_code == 204, response.text
        client.headers["X-CSRF-Token"] = client.get("/api/v1/auth/me").json()["csrf_token"]
        return client

    return sign_in
