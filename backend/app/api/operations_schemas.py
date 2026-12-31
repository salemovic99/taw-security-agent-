"""Shapes of the dashboard, search, notifications, reports and audit log."""

from datetime import datetime
from typing import Annotated, Any, Literal
from uuid import UUID

from pydantic import BaseModel, Field

from app.api.inventory_schemas import EventOut
from app.api.schemas import In, Out
from app.api.security_schemas import Severity
from app.services.notifications import EventType
from app.services.reports import ReportType


class Metric(BaseModel):
    """A number and the list that contains exactly the counted records."""

    group: str
    key: str
    value: int
    resource: str
    params: dict[str, str]


class DashboardOut(BaseModel):
    generated_at: datetime
    stale_after_hours: int
    metrics: list[Metric]
    recent_events: list[EventOut]


class SearchHit(BaseModel):
    kind: Literal["asset", "finding", "remediation_task", "vulnerability", "policy", "document"]
    id: UUID
    title: str
    detail: str | None


class SearchGroup(BaseModel):
    kind: str
    total: int
    hits: list[SearchHit]


class PlatformOut(BaseModel):
    """Settings from the server configuration. They can be read here, not changed."""

    environment: str
    sign_in: str
    session_idle_minutes: int
    session_absolute_hours: int
    stale_after_hours: int
    ai_model: str
    ai_embedding_model: str


class NotificationOut(Out):
    id: UUID
    site_id: UUID
    finding_id: UUID | None
    task_id: UUID | None
    notification_type: str
    title: str
    message: str | None
    is_read: bool
    created_at: datetime


class UnreadOut(BaseModel):
    unread: int


class NotificationSettingsOut(BaseModel):
    site_id: UUID
    is_enabled: bool
    minimum_severity: Severity
    events: dict[EventType, bool]


class NotificationSettingsUpdate(In):
    site_id: UUID
    is_enabled: bool
    minimum_severity: Severity
    events: dict[EventType, bool]


class ReportTypeOut(BaseModel):
    type: ReportType
    title: str
    days: int
    permissions: list[str]


class ReportCreate(In):
    site_id: UUID
    report_type: ReportType
    days: Annotated[int | None, Field(ge=1, le=366)] = None


class ReportOut(Out):
    id: UUID
    site_id: UUID
    report_type: str
    report_title: str
    period_start: datetime
    period_end: datetime
    classification: str | None
    status: str
    generated_at: datetime | None
    created_at: datetime
    requested_by_name: str | None = None


class ReportDetail(ReportOut):
    summary: dict[str, Any] | None
    coverage_summary: dict[str, Any] | None


class AuditOut(Out):
    id: UUID
    site_id: UUID | None
    actor_id: UUID | None
    actor_name: str | None = None
    action: str
    resource_type: str | None
    resource_id: UUID | None
    result: str | None
    previous_values: dict[str, Any] | None
    new_values: dict[str, Any] | None
    source_ip: str | None
    correlation_id: str | None
    occurred_at: datetime
