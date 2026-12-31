"""Notifications, reports and the audit log."""

from collections.abc import Callable
from datetime import UTC, datetime
from typing import Annotated, Any, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Response
from kombu.exceptions import OperationalError
from pydantic import AwareDatetime
from sqlalchemy import ColumnElement, Select, and_, func, or_, select, update

from app.api.deps import CurrentPrincipal, Db, Principal, deny, require_somewhere
from app.api.listing import Paging, audit_export, check_site, csv_response, export_rows, fetch_page, in_scope
from app.api.operations_schemas import (
    AuditOut,
    NotificationOut,
    NotificationSettingsOut,
    NotificationSettingsUpdate,
    ReportCreate,
    ReportDetail,
    ReportOut,
    ReportTypeOut,
    UnreadOut,
)
from app.api.schemas import Page
from app.core.errors import AppError, not_found
from app.models.identity import Site, User
from app.models.operations import AuditLog, Notification, NotificationSetting, Report
from app.services import audit, notifications, reports
from app.services.report_files import as_csv, as_pdf

router = APIRouter()
Pages = Annotated[Paging, Depends()]


def _page(items: list[Any], total: int, paging: Paging) -> Any:
    return Page(items=items, total=total, limit=paging.limit, offset=paging.offset)


# --- Notifications -----------------------------------------------------------

ReadNotifications = Annotated[Principal, Depends(require_somewhere(notifications.READ))]


def _mine(principal: Principal) -> ColumnElement[bool]:
    """Own notifications. After losing a permission, the person no longer sees what depends on it."""
    allowed = or_(
        *(
            and_(Notification.notification_type == kind, in_scope(principal, rule.permission, Notification.site_id))
            for kind, rule in notifications.RULES.items()
        )
    )
    return and_(
        Notification.recipient_id == principal.user.id,
        in_scope(principal, notifications.READ, Notification.site_id),
        allowed,
    )


@router.get("/notifications", tags=["notifications"])
def list_notifications(
    principal: ReadNotifications, db: Db, paging: Pages, is_read: bool | None = None
) -> Page[NotificationOut]:
    query = (
        select(Notification).where(_mine(principal)).order_by(Notification.created_at.desc(), Notification.id)
    )
    if is_read is not None:
        query = query.where(Notification.is_read == is_read)
    rows, total = fetch_page(db, query, paging)
    return _page([NotificationOut.model_validate(item) for (item,) in rows], total, paging)


@router.get("/notifications/unread-count", tags=["notifications"])
def count_unread(principal: ReadNotifications, db: Db) -> UnreadOut:
    unread = select(func.count()).select_from(Notification).where(_mine(principal), Notification.is_read.is_(False))
    return UnreadOut(unread=db.scalar(unread) or 0)


def _mark_read(db: Db, *conditions: ColumnElement[bool]) -> None:
    db.execute(
        update(Notification)
        .where(Notification.is_read.is_(False), *conditions)
        .values(is_read=True, read_at=datetime.now(UTC))
        .execution_options(synchronize_session=False)
    )
    db.commit()


@router.post("/notifications/read-all", status_code=204, tags=["notifications"])
def read_all(principal: ReadNotifications, db: Db) -> None:
    _mark_read(db, _mine(principal))


@router.post("/notifications/{notification_id}/read", status_code=204, tags=["notifications"])
def read_one(notification_id: UUID, principal: ReadNotifications, db: Db) -> None:
    mine = (Notification.id == notification_id, _mine(principal))
    if not db.scalar(select(Notification.id).where(*mine)):
        raise not_found("The notification")
    _mark_read(db, *mine)


def _settings_out(principal: Principal, site_id: UUID, setting: NotificationSetting | None) -> NotificationSettingsOut:
    chosen = notifications.preferences(principal.access, site_id, setting)
    # What the person may not read is not offered either.
    events = {
        name: value
        for name, value in chosen.events.items()
        if principal.access.allows(notifications.RULES[name].permission, site_id)
    }
    return NotificationSettingsOut(
        site_id=site_id, is_enabled=chosen.is_enabled, minimum_severity=chosen.minimum_severity, events=events
    )


@router.get("/notification-settings", tags=["notifications"])
def list_notification_settings(principal: ReadNotifications, db: Db) -> list[NotificationSettingsOut]:
    """The effective settings of the signed-in person for each site."""
    rows = db.execute(
        select(Site.id, NotificationSetting)
        .outerjoin(
            NotificationSetting,
            and_(
                NotificationSetting.site_id == Site.id,
                NotificationSetting.user_id == principal.user.id,
                NotificationSetting.channel == notifications.CHANNEL,
            ),
        )
        .where(in_scope(principal, notifications.READ, Site.id), Site.status == "active")
        .order_by(Site.name)
    )
    return [_settings_out(principal, site_id, setting) for site_id, setting in rows]


@router.put("/notification-settings", tags=["notifications"])
def save_notification_settings(
    body: NotificationSettingsUpdate, principal: CurrentPrincipal, db: Db
) -> NotificationSettingsOut:
    check_site(db, principal, body.site_id, notifications.READ)
    setting = notifications.save_preferences(
        db,
        principal.user,
        body.site_id,
        is_enabled=body.is_enabled,
        minimum_severity=body.minimum_severity,
        events=dict(body.events),
    )
    db.commit()
    return _settings_out(principal, body.site_id, setting)


# --- Reports -----------------------------------------------------------------

ReadReports = Annotated[Principal, Depends(require_somewhere(reports.READ))]


def get_report_queue() -> Callable[[UUID], None]:
    def enqueue(report_id: UUID) -> None:
        # Imported here so that the API does not need a broker to start.
        from app.worker import generate_report

        generate_report.apply_async(args=[str(report_id)], retry=False)

    return enqueue


def _readable(principal: Principal) -> ColumnElement[bool]:
    """A report repeats records, so a reader needs the permission for each kind that it contains."""
    return or_(
        *(
            and_(
                Report.report_type == kind,
                *(
                    in_scope(principal, code, Report.site_id)
                    for code in (reports.READ, *definition.permissions)
                ),
            )
            for kind, definition in reports.REPORTS.items()
        )
    )


def _report_out(report: Report, name: str | None) -> ReportOut:
    return ReportOut.model_validate(report).model_copy(update={"requested_by_name": name})


def _report(db: Db, principal: Principal, report_id: UUID) -> Report:
    report = db.scalar(select(Report).where(Report.id == report_id, _readable(principal)))
    if report is None:
        raise not_found("The report")
    return report


@router.get("/report-types", tags=["reports"])
def list_report_types(principal: ReadReports) -> list[ReportTypeOut]:
    return [
        ReportTypeOut(type=kind, title=item.title, days=item.days, permissions=list(item.permissions))
        for kind, item in reports.REPORTS.items()
    ]


@router.get("/reports", tags=["reports"])
def list_reports(
    principal: ReadReports,
    db: Db,
    paging: Pages,
    site_id: UUID | None = None,
    report_type: reports.ReportType | None = None,
) -> Page[ReportOut]:
    query = (
        select(Report, User.display_name)
        .outerjoin(User, User.id == Report.requested_by)
        .where(_readable(principal))
        .order_by(Report.created_at.desc(), Report.id)
    )
    if site_id:
        query = query.where(Report.site_id == site_id)
    if report_type:
        query = query.where(Report.report_type == report_type)
    rows, total = fetch_page(db, query, paging)
    return _page([_report_out(*row) for row in rows], total, paging)


@router.post("/reports", status_code=202, tags=["reports"])
def create_report(
    body: ReportCreate,
    principal: CurrentPrincipal,
    db: Db,
    enqueue: Annotated[Callable[[UUID], None], Depends(get_report_queue)],
) -> ReportOut:
    check_site(db, principal, body.site_id, reports.GENERATE)
    if not reports.allowed(principal.access, reports.GENERATE, body.report_type, body.site_id):
        deny(db, principal, f"report:{body.report_type}", body.site_id)
    report = reports.request(db, principal.user, body.site_id, body.report_type, body.days, datetime.now(UTC))
    db.commit()  # the worker must find the report
    try:
        enqueue(report.id)
    except OperationalError as exc:
        reports.fail_unqueued(db, report.id, principal.user.organization_id)
        raise AppError(503, "queue_unavailable", "The report could not be started. Try again later.") from exc
    return _report_out(report, principal.user.display_name)


@router.get("/reports/{report_id}", tags=["reports"])
def read_report(report_id: UUID, principal: ReadReports, db: Db) -> ReportDetail:
    return ReportDetail.model_validate(_report(db, principal, report_id))


@router.get("/reports/{report_id}/{file_format}", tags=["reports"], response_class=Response)
def download_report(
    report_id: UUID, file_format: Literal["pdf", "csv"], principal: ReadReports, db: Db
) -> Response:
    report = _report(db, principal, report_id)
    if report.status != "completed":
        raise AppError(409, "report_not_ready", "This report is not finished.")
    content, media_type = (
        (as_pdf(report), "application/pdf") if file_format == "pdf" else (as_csv(report), "text/csv; charset=utf-8")
    )
    audit.record(
        db,
        organization_id=principal.user.organization_id,
        site_id=report.site_id,
        actor_id=principal.user.id,
        action="report.downloaded",
        resource_type="report",
        resource_id=report.id,
        new={"format": file_format},
    )
    db.commit()
    name = f"{(report.report_type or 'report').replace('_', '-')}-{report.period_end:%Y-%m-%d}.{file_format}"
    return Response(content, media_type=media_type, headers={"Content-Disposition": f'attachment; filename="{name}"'})


# --- Audit log ---------------------------------------------------------------

ReadAudit = Annotated[Principal, Depends(require_somewhere("audit_logs:read"))]
Word = Annotated[str | None, Query(max_length=100)]


def _audit_query(
    principal: ReadAudit,
    q: Word = None,
    site_id: UUID | None = None,
    actor_id: UUID | None = None,
    resource_type: Word = None,
    resource_id: UUID | None = None,
    result: Literal["success", "failure", "denied"] | None = None,
    occurred_from: AwareDatetime | None = None,
    occurred_before: AwareDatetime | None = None,
) -> Select[Any]:
    """Records without a site, such as sign-ins, are only for people with an organization-wide permission."""
    query = (
        select(AuditLog, User.display_name)
        .outerjoin(User, User.id == AuditLog.actor_id)
        .where(AuditLog.organization_id == principal.user.organization_id)
    )
    if principal.access.sites_for("audit_logs:read") is not None:
        query = query.where(in_scope(principal, "audit_logs:read", AuditLog.site_id))
    if q:
        columns = (AuditLog.action, User.display_name, AuditLog.correlation_id)
        query = query.where(or_(*(column.icontains(q, autoescape=True) for column in columns)))
    for column, value in (
        (AuditLog.site_id, site_id),
        (AuditLog.actor_id, actor_id),
        (AuditLog.resource_type, resource_type),
        (AuditLog.resource_id, resource_id),
        (AuditLog.result, result),
    ):
        if value is not None:
            query = query.where(column == value)
    if occurred_from:
        query = query.where(AuditLog.occurred_at >= occurred_from)
    if occurred_before:
        query = query.where(AuditLog.occurred_at < occurred_before)
    return query.order_by(AuditLog.occurred_at.desc(), AuditLog.id)


AuditQuery = Annotated[Select[Any], Depends(_audit_query)]


@router.get("/audit-logs", tags=["audit"])
def list_audit_logs(query: AuditQuery, db: Db, paging: Pages) -> Page[AuditOut]:
    rows, total = fetch_page(db, query, paging)
    items = [AuditOut.model_validate(item).model_copy(update={"actor_name": name}) for item, name in rows]
    return _page(items, total, paging)


@router.get("/audit-logs/export.csv", tags=["audit"], response_class=Response)
def export_audit_logs(query: AuditQuery, principal: ReadAudit, db: Db) -> Response:
    rows = export_rows(db, query)
    audit_export(db, principal, "audit_log.exported", len(rows))
    columns = (
        "occurred_at",
        "action",
        "result",
        "resource_type",
        "resource_id",
        "site_id",
        "actor_id",
        "previous_values",
        "new_values",
        "source_ip",
        "correlation_id",
    )
    return csv_response(
        "audit-log.csv",
        ["actor", *columns],
        [(name, *(getattr(item, column) for column in columns)) for item, name in rows],
    )
