"""Integration settings, health, manual synchronization and history."""

from collections.abc import Callable
from datetime import UTC, datetime
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends
from kombu.exceptions import OperationalError
from sqlalchemy import select

from app.api.deps import CurrentPrincipal, Db, Principal, require_somewhere
from app.api.inventory_schemas import (
    CheckOut,
    IntegrationCreate,
    IntegrationOut,
    IntegrationTypeOut,
    IntegrationUpdate,
    RunOut,
)
from app.api.listing import Paging, check_site, fetch_page, in_scope, load
from app.api.schemas import Page
from app.core.errors import AppError
from app.domain.inventory import Health, integration_health
from app.integrations.registry import ADAPTERS
from app.models.integrations import Integration, IntegrationRun
from app.services import audit
from app.services import integrations as service

router = APIRouter(tags=["integrations"])
ReadIntegrations = Annotated[Principal, Depends(require_somewhere("integrations:read"))]


def _out(integration: Integration) -> IntegrationOut:
    health = integration_health(
        is_enabled=integration.is_enabled,
        last_outcome=integration.status,
        last_success=integration.last_success_at,
        interval_minutes=integration.sync_interval_minutes,
        now=datetime.now(UTC),
    )
    return IntegrationOut.model_validate(integration).model_copy(update={"health": health})


def get_sync_queue() -> Callable[[UUID], None]:
    def enqueue(integration_id: UUID) -> None:
        # Imported here so that the API does not need a broker to start.
        from app.worker import sync_integration

        try:
            sync_integration.apply_async(args=[str(integration_id), False], expires=300, retry=False)
        except OperationalError as exc:
            raise AppError(503, "queue_unavailable", "The job could not be started. Try again later.") from exc

    return enqueue


@router.get("/integration-types")
def list_types(principal: ReadIntegrations) -> list[IntegrationTypeOut]:
    return [
        IntegrationTypeOut(type=a.type, label=a.label, provides=list(a.provides)) for a in ADAPTERS.values()
    ]


@router.get("/integrations")
def list_integrations(
    principal: ReadIntegrations, db: Db, site_id: UUID | None = None, health: Health | None = None
) -> list[IntegrationOut]:
    query = select(Integration).where(in_scope(principal, "integrations:read", Integration.site_id))
    if site_id:
        query = query.where(Integration.site_id == site_id)
    items = [_out(i) for i in db.scalars(query.order_by(Integration.name, Integration.id))]
    return [item for item in items if health is None or item.health == health]


@router.post("/integrations", status_code=201)
def create_integration(body: IntegrationCreate, principal: CurrentPrincipal, db: Db) -> IntegrationOut:
    check_site(db, principal, body.site_id, "integrations:manage")
    integration = service.create(db, principal.user, **body.model_dump())
    db.commit()
    return _out(integration)


@router.patch("/integrations/{integration_id}")
def update_integration(
    integration_id: UUID, body: IntegrationUpdate, principal: CurrentPrincipal, db: Db
) -> IntegrationOut:
    integration = load(db, principal, Integration, integration_id, "integrations:manage", lock=True)
    service.update(db, principal.user, integration, body.model_dump(exclude_unset=True))
    db.commit()
    return _out(integration)


@router.post("/integrations/{integration_id}/check")
def check_integration(integration_id: UUID, principal: CurrentPrincipal, db: Db) -> CheckOut:
    integration = load(db, principal, Integration, integration_id, "integrations:sync")
    return CheckOut(message=service.check(integration))


@router.post("/integrations/{integration_id}/sync", status_code=202)
def sync_integration(
    integration_id: UUID,
    principal: CurrentPrincipal,
    db: Db,
    enqueue: Annotated[Callable[[UUID], None], Depends(get_sync_queue)],
) -> CheckOut:
    integration = load(db, principal, Integration, integration_id, "integrations:sync")
    if not integration.is_enabled:
        raise AppError(409, "integration_disabled", "Enable the integration first.")
    enqueue(integration.id)
    audit.record(
        db,
        organization_id=principal.user.organization_id,
        site_id=integration.site_id,
        actor_id=principal.user.id,
        action="integration.sync_requested",
        resource_type="integration",
        resource_id=integration.id,
    )
    db.commit()
    return CheckOut(message="The synchronization was requested.")


@router.get("/integration-runs")
def list_runs(
    principal: ReadIntegrations,
    db: Db,
    paging: Annotated[Paging, Depends()],
    integration_id: UUID | None = None,
) -> Page[RunOut]:
    query = (
        select(IntegrationRun, Integration.name)
        .join(Integration, Integration.id == IntegrationRun.integration_id)
        .where(in_scope(principal, "integrations:read", Integration.site_id))
        .order_by(IntegrationRun.started_at.desc().nulls_last(), IntegrationRun.id)
    )
    if integration_id:
        query = query.where(IntegrationRun.integration_id == integration_id)
    rows, total = fetch_page(db, query, paging)
    items = [RunOut.model_validate(run).model_copy(update={"integration_name": name}) for run, name in rows]
    return Page(items=items, total=total, limit=paging.limit, offset=paging.offset)
