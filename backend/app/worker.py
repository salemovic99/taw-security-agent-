"""Celery application and background jobs."""

import logging
from datetime import UTC, datetime
from uuid import UUID

from celery import Celery, Task
from sqlalchemy import select
from sqlalchemy.exc import OperationalError

from app.core.config import get_settings
from app.core.correlation import configure_logging
from app.db.session import get_sessionmaker
from app.models.identity import Site
from app.services import analysis, identity, integrations, risk

logger = logging.getLogger("taw.worker")
configure_logging()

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
        },
        "schedule-integrations": {
            "task": "integrations.schedule_due",
            "schedule": 60,
            "options": {"expires": 60},
        },
        "analyze-sites": {
            "task": "security.schedule_analysis",
            "schedule": 120,
            "options": {"expires": 120},
        },
        "expire-risk-exceptions": {
            "task": "risk.expire_exceptions",
            "schedule": 300,
            "options": {"expires": 300},
        },
    },
)

RETRY = {"autoretry_for": (OperationalError,), "retry_backoff": True, "max_retries": 3}


@app.task(name="identity.expire_role_assignments", **RETRY)
def expire_role_assignments() -> None:
    """Idempotent: rows that are already closed are not selected again."""
    with get_sessionmaker()() as db:
        count = identity.expire_assignments(db)
        db.commit()
    logger.info("Expired %d role assignments", count)


@app.task(name="integrations.schedule_due", **RETRY)
def schedule_due() -> None:
    """Starts one job per due integration. A duplicate finds nothing to do and ends."""
    with get_sessionmaker()() as db:
        due = integrations.due_integrations(db, datetime.now(UTC))
        db.commit()
    for integration_id in due:
        sync_integration.apply_async(args=[str(integration_id), True], expires=300)


@app.task(name="integrations.sync", bind=True, **RETRY)
def sync_integration(self: Task, integration_id: str, scheduled: bool) -> None:
    with get_sessionmaker()() as db:
        run = integrations.run_sync(
            db, UUID(integration_id), scheduled=scheduled, job_reference=self.request.id
        )
        status = run.status if run else "nothing to do"
    logger.info("Integration %s: %s", integration_id, status)


@app.task(name="security.schedule_analysis", **RETRY)
def schedule_analysis() -> None:
    with get_sessionmaker()() as db:
        sites = db.scalars(select(Site.id).where(Site.status == "active")).all()
    for site_id in sites:
        analyze_site.apply_async(args=[str(site_id)], expires=120)


@app.task(name="security.analyze_site", **RETRY)
def analyze_site(site_id: str) -> None:
    with get_sessionmaker()() as db:
        counts = analysis.analyze_site(db, UUID(site_id), datetime.now(UTC))
        db.commit()
    logger.info("Analyzed site %s: %s", site_id, counts)


@app.task(name="risk.expire_exceptions", **RETRY)
def expire_exceptions() -> None:
    with get_sessionmaker()() as db:
        count = risk.expire_exceptions(db, datetime.now(UTC))
        db.commit()
    logger.info("Expired %d risk exceptions", count)
