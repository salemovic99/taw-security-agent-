"""Integration settings and synchronization."""

import json
import logging
import time
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.core.errors import AppError
from app.domain.sanitize import sanitize
from app.integrations.base import MAX_RECORDS, Adapter, AdapterError
from app.integrations.registry import ADAPTERS, get_adapter
from app.models.identity import Site, User
from app.models.integrations import Integration, IntegrationRun
from app.services import audit
from app.services.ingest import Result, ingest

logger = logging.getLogger("taw.integrations")

FETCH_ATTEMPTS = 3
MAX_CONFIGURATION_BYTES = 16 * 1024
# Longer than the hard time limit of a worker task, so a run this old is certainly dead.
ABANDONED_AFTER = timedelta(minutes=15)


def _check_settings(changes: dict[str, Any]) -> None:
    configuration = changes.get("configuration")
    if configuration is not None and len(json.dumps(configuration).encode()) > MAX_CONFIGURATION_BYTES:
        raise AppError(422, "too_large", "The configuration is limited to 16 KB.")
    if configuration is not None and sanitize(configuration) != configuration:
        raise AppError(
            422,
            "secret_in_configuration",
            "The configuration seems to contain a credential. Store it as a secret file and enter its name.",
        )
    if changes.get("is_enabled"):
        try:
            get_adapter(changes["integration_type"])
        except AdapterError as exc:
            raise AppError(409, exc.code, str(exc)) from exc


def create(db: Session, actor: User, *, site_id: UUID, **values: Any) -> Integration:
    if values["integration_type"] not in ADAPTERS:
        raise AppError(422, "unknown_type", "This integration type is not supported.")
    _check_settings(values)
    integration = Integration(site_id=site_id, created_by=actor.id, **values)
    db.add(integration)
    db.flush()
    audit.record(
        db,
        organization_id=actor.organization_id,
        site_id=site_id,
        actor_id=actor.id,
        action="integration.created",
        resource_type="integration",
        resource_id=integration.id,
        new=values,
    )
    return integration


def update(db: Session, actor: User, integration: Integration, changes: dict[str, Any]) -> Integration:
    _check_settings(changes | {"integration_type": integration.integration_type})
    previous = {key: getattr(integration, key) for key in changes}
    for key, value in changes.items():
        setattr(integration, key, value)
    if changes.get("is_enabled") or "sync_interval_minutes" in changes:
        integration.next_sync_at = None  # due now
    audit.record(
        db,
        organization_id=actor.organization_id,
        site_id=integration.site_id,
        actor_id=actor.id,
        action="integration.updated",
        resource_type="integration",
        resource_id=integration.id,
        previous=previous,
        new=changes,
    )
    db.flush()
    return integration


def check(integration: Integration) -> str:
    try:
        return get_adapter(integration.integration_type).check()
    except AdapterError as exc:
        raise AppError(409, exc.code, str(exc)) from exc


# --- Synchronization ---------------------------------------------------------


def due_integrations(db: Session, now: datetime) -> list[UUID]:
    """Also closes runs whose worker died, so that they do not block the next one."""
    for run in db.scalars(
        select(IntegrationRun)
        .where(IntegrationRun.status == "running", IntegrationRun.started_at < now - ABANDONED_AFTER)
        .with_for_update(skip_locked=True)
    ):
        run.status = "failed"
        run.error_code = "abandoned"
        run.error_message = "The synchronization was interrupted."
        run.completed_at = now
    db.flush()
    return list(
        db.scalars(
            select(Integration.id)
            .join(Site, Site.id == Integration.site_id)
            .where(
                Integration.is_enabled,
                Site.status == "active",
                or_(Integration.next_sync_at.is_(None), Integration.next_sync_at <= now),
            )
        )
    )


def _fetch(adapter: Adapter, now: datetime, sleep: Callable[[float], None]) -> list[dict[str, Any]]:
    for attempt in range(1, FETCH_ATTEMPTS + 1):
        try:
            records = adapter.fetch(now)
        except AdapterError as exc:
            if not exc.retryable or attempt == FETCH_ATTEMPTS:
                raise
            sleep(2**attempt)
            continue
        if len(records) > MAX_RECORDS:
            raise AdapterError("too_many_records", f"The source returned more than {MAX_RECORDS} records.")
        return records
    raise AssertionError("unreachable")


def _describe(result: Result) -> str | None:
    notes = []
    if result.rejected:
        notes.append(f"{result.rejected} invalid records were skipped.")
    if result.unresolved_links:
        notes.append(f"{result.unresolved_links} connections refer to unknown devices.")
    return " ".join(notes) or None


def run_sync(
    db: Session,
    integration_id: UUID,
    *,
    scheduled: bool,
    job_reference: str | None = None,
    now: datetime | None = None,
    sleep: Callable[[float], None] = time.sleep,
) -> IntegrationRun | None:
    """Synchronize one integration. Commits. Returns None when there is nothing to do."""
    now = now or datetime.now(UTC)
    row = db.execute(
        select(Integration, Site.organization_id)
        .join(Site, Site.id == Integration.site_id)
        .where(Integration.id == integration_id, Integration.is_enabled, Site.status == "active")
        .with_for_update(of=Integration)
    ).one_or_none()
    if row is None:
        db.rollback()
        return None
    integration, organization_id = row
    already_running = db.scalar(
        select(IntegrationRun.id)
        .where(
            IntegrationRun.integration_id == integration.id,
            IntegrationRun.status == "running",
            IntegrationRun.started_at >= now - ABANDONED_AFTER,
        )
        .limit(1)
    )
    # A scheduled job can arrive late, after another one has done the work.
    not_due = scheduled and integration.next_sync_at is not None and integration.next_sync_at > now
    if already_running or not_due:
        db.rollback()
        return None

    run = IntegrationRun(
        integration_id=integration.id, job_reference=job_reference, status="running", started_at=now
    )
    db.add(run)
    integration.next_sync_at = now + timedelta(minutes=integration.sync_interval_minutes or 60)
    db.commit()

    try:
        adapter = get_adapter(integration.integration_type)
        records = _fetch(adapter, now, sleep)
        # Taken after reading, so that a slow source does not block the site.
        db.execute(select(func.pg_advisory_xact_lock(func.hashtextextended(str(integration.site_id), 0))))
        result = ingest(db, integration, adapter, records, now)
    except AdapterError as exc:
        db.rollback()
        _finish(db, run, integration, organization_id, "failed", exc.code, str(exc))
    except Exception:
        db.rollback()
        logger.exception("Synchronization of integration %s failed", integration_id)
        message = "An unexpected error occurred. The worker log has the details."
        _finish(db, run, integration, organization_id, "failed", "internal_error", message)
    else:
        run.records_received = result.received
        run.records_processed = result.processed
        run.records_rejected = result.rejected
        note = _describe(result)
        # If every record was refused, the source is not usable and must not look healthy.
        if result.received and not result.processed:
            _finish(db, run, integration, organization_id, "failed", "all_rejected", note)
        else:
            integration.last_success_at = now
            _finish(db, run, integration, organization_id, "partial" if note else "succeeded", None, note)
    return run


def _finish(
    db: Session,
    run: IntegrationRun,
    integration: Integration,
    organization_id: UUID,
    status: str,
    error_code: str | None,
    message: str | None,
) -> None:
    run.status = status
    run.error_code = error_code
    run.error_message = message
    run.completed_at = datetime.now(UTC)
    integration.status = status
    audit.record(
        db,
        organization_id=organization_id,
        site_id=integration.site_id,
        action="integration.synchronized",
        resource_type="integration",
        resource_id=integration.id,
        result="failure" if status == "failed" else "success",
        new={
            "run_id": run.id,
            "status": status,
            "processed": run.records_processed,
            "rejected": run.records_rejected,
            "error_code": error_code,
        },
    )
    db.commit()
