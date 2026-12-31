"""The commands for the load test and for trying the real language model."""

from datetime import UTC, datetime

import pytest
from sqlalchemy import func, select
from test_phase4_integration import ScriptedModel, analyzed  # noqa: F401

from app.core.config import get_settings
from app.core.errors import AppError
from app.dev_checks import QUESTIONS, check_ai, seed_load
from app.models.network import Asset

pytestmark = pytest.mark.integration


def test_load_site(login, seeded):
    seed_load(seeded, get_settings(), 40, datetime.now(UTC))
    seeded.commit()
    client = login("administrator")
    assert client.get("/api/v1/findings", params={"q": "Load test"}).json()["total"] == 20
    with pytest.raises(AppError):
        seed_load(seeded, get_settings(), 40, datetime.now(UTC))
    assert seeded.scalar(select(func.count()).select_from(Asset)) == 40


def test_every_ai_module_is_tried(analyzed):  # noqa: F811
    attempts = check_ai(analyzed, get_settings(), ScriptedModel())
    assert len(attempts) == 3 * 2 + 3 + len(QUESTIONS)
    assert {attempt.status for attempt in attempts} == {"completed"}


@pytest.mark.parametrize("values", [{"app_env": "production"}, {"auth_mode": "entra"}])
def test_not_in_production(seeded, values):
    settings = get_settings().model_copy(update=values)
    with pytest.raises(AppError):
        seed_load(seeded, settings, 1, datetime.now(UTC))
    with pytest.raises(AppError):
        check_ai(seeded, settings, ScriptedModel())
