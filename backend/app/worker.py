"""Celery application. Later phases add their jobs here."""

import logging

from celery import Celery
from sqlalchemy.exc import OperationalError

from app.core.config import get_settings
from app.db.session import get_sessionmaker
from app.services import identity

logger = logging.getLogger(__name__)

app = Celery("taw_guardian", broker=get_settings().redis_url(0))
app.conf.update(
    task_serializer="json",
    accept_content=["json"],
    task_ignore_result=True,  # outcomes are stored in PostgreSQL, not in a result backend
    task_acks_late=True,
    task_reject_on_worker_lost=True,
    worker_prefetch_multiplier=1,
    task_soft_time_limit=240,
    task_time_limit=300,
    timezone="UTC",
    broker_connection_retry_on_startup=True,
    beat_schedule={
        "expire-role-assignments": {
            "task": "identity.expire_role_assignments",
            "schedule": 300,
            "options": {"expires": 300},
        }
    },
)


@app.task(
    name="identity.expire_role_assignments",
    autoretry_for=(OperationalError,),
    retry_backoff=True,
    max_retries=3,
)
def expire_role_assignments() -> None:
    """Idempotent: rows that are already closed are not selected again."""
    with get_sessionmaker()() as db:
        count = identity.expire_assignments(db)
        db.commit()
    logger.info("Expired %d role assignments", count)
