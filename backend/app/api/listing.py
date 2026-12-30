"""Site scoping, paging and CSV export, shared by all list endpoints."""

import csv
import io
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Annotated, Any, Literal
from uuid import UUID

from fastapi import Query, Response
from sqlalchemy import ColumnElement, Row, Select, func, select
from sqlalchemy.orm import Session

from app.api.deps import Principal, authorize
from app.core.errors import AppError, not_found
from app.models.findings import SecurityFinding
from app.models.identity import Site
from app.services import audit

EXPORT_LIMIT = 10_000


def in_scope(principal: Principal, permission: str, site_column: Any) -> ColumnElement[bool]:
    """Limits a query to the sites for which the user has the permission."""
    sites = principal.access.sites_for(permission)
    if sites is None:
        return site_column.in_(
            select(Site.id).where(Site.organization_id == principal.user.organization_id)
        )
    return site_column.in_(list(sites))


def load[T](
    db: Session, principal: Principal, model: type[T], record_id: UUID, permission: str, *, lock: bool = False
) -> T:
    """One record with a site_id. 404 outside the organization, 403 without the permission."""
    entity: Any = model
    query = (
        select(entity)
        .join(Site, Site.id == entity.site_id)
        .where(entity.id == record_id, Site.organization_id == principal.user.organization_id)
    )
    record = db.scalar(query.with_for_update(of=entity) if lock else query)
    if record is None:
        raise not_found("The record")
    authorize(db, principal, permission, record.site_id)
    return record


def load_with_finding[T](
    db: Session, principal: Principal, model: type[T], record_id: UUID, permission: str | None, *, lock: bool = False
) -> tuple[T, SecurityFinding]:
    """A task or exception with its finding, which decides about the site.

    Without a permission the caller must call authorize() itself.
    """
    entity: Any = model
    query = (
        select(entity, SecurityFinding)
        .join(SecurityFinding, SecurityFinding.id == entity.finding_id)
        .join(Site, Site.id == SecurityFinding.site_id)
        .where(entity.id == record_id, Site.organization_id == principal.user.organization_id)
    )
    row = db.execute(query.with_for_update(of=[entity, SecurityFinding]) if lock else query).one_or_none()
    if row is None:
        raise not_found("The record")
    record, finding = row
    if permission:
        authorize(db, principal, permission, finding.site_id)
    return record, finding


def check_site(db: Session, principal: Principal, site_id: UUID, permission: str) -> None:
    """Before creating a record in a site."""
    if not db.scalar(
        select(Site.id).where(
            Site.id == site_id,
            Site.organization_id == principal.user.organization_id,
            Site.status == "active",
        )
    ):
        raise not_found("The site")
    authorize(db, principal, permission, site_id)


@dataclass(frozen=True)
class Paging:
    limit: Annotated[int, Query(ge=1, le=100)] = 25
    offset: Annotated[int, Query(ge=0)] = 0
    order: Annotated[Literal["asc", "desc"], Query()] = "asc"

    def sorted(self, column: Any) -> ColumnElement[Any]:
        return (column.desc() if self.order == "desc" else column.asc()).nulls_last()


def fetch_page(db: Session, query: Select[Any], paging: Paging) -> tuple[Sequence[Row[Any]], int]:
    total = db.scalar(select(func.count()).select_from(query.order_by(None).subquery())) or 0
    return db.execute(query.limit(paging.limit).offset(paging.offset)).all(), total


def _cell(value: Any) -> str:
    text = "" if value is None else str(value)
    # Spreadsheet programs would run such a value as a formula.
    return f"'{text}" if text.startswith(("=", "+", "-", "@", "\t", "\r")) else text


def csv_response(filename: str, header: Sequence[str], rows: Iterable[Sequence[Any]]) -> Response:
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(header)
    writer.writerows([_cell(value) for value in row] for row in rows)
    return Response(
        "\ufeff" + buffer.getvalue(),  # the mark makes Excel read UTF-8
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


def audit_export(db: Session, principal: Principal, action: str, count: int) -> None:
    audit.record(
        db,
        organization_id=principal.user.organization_id,
        actor_id=principal.user.id,
        action=action,
        new={"rows": count},
    )
    db.commit()


def export_rows(db: Session, query: Select[Any]) -> Sequence[Row[Any]]:
    """Refuses instead of cutting off silently."""
    rows = db.execute(query.limit(EXPORT_LIMIT + 1)).all()
    if len(rows) > EXPORT_LIMIT:
        raise AppError(422, "export_too_large", f"An export is limited to {EXPORT_LIMIT} rows. Use more filters.")
    return rows
