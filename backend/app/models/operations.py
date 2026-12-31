"""Module I: notifications, reports and auditing (tables 43-46)."""

import uuid
from datetime import datetime

from sqlalchemy import CheckConstraint, UniqueConstraint, func
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import (
    SEVERITIES,
    Base,
    Created,
    Identified,
    Json,
    Timestamps,
    actor,
    fk,
    flag,
    idx,
    inet,
    one_of,
    str20,
    str30,
    str50,
    str100,
    str128,
    str255,
)


class NotificationSetting(Identified, Timestamps, Base):
    __tablename__ = "notification_settings"
    __table_args__ = (
        UniqueConstraint("user_id", "site_id", "channel"),
        one_of("minimum_severity", SEVERITIES),
    )

    user_id: Mapped[uuid.UUID] = fk("users", index=False)
    site_id: Mapped[uuid.UUID] = fk("sites")
    channel: Mapped[str30]
    minimum_severity: Mapped[str20 | None]
    event_preferences: Mapped[Json | None]
    is_enabled: Mapped[bool] = flag(True)


class Notification(Identified, Created, Base):
    __tablename__ = "notifications"
    __table_args__ = (
        UniqueConstraint("recipient_id", "channel", "deduplication_key"),
        idx("notifications", "recipient_id", "is_read", "created_at"),
    )

    site_id: Mapped[uuid.UUID] = fk("sites")
    recipient_id: Mapped[uuid.UUID] = fk("users", index=False)
    finding_id: Mapped[uuid.UUID | None] = fk("security_findings", index=False)
    task_id: Mapped[uuid.UUID | None] = fk("remediation_tasks", index=False)
    notification_type: Mapped[str50 | None]
    channel: Mapped[str30 | None]
    title: Mapped[str255 | None]
    message: Mapped[str | None]
    deduplication_key: Mapped[str128 | None]
    delivery_status: Mapped[str30 | None]
    is_read: Mapped[bool] = flag(False)
    sent_at: Mapped[datetime | None]
    read_at: Mapped[datetime | None]


class Report(Identified, Created, Base):
    __tablename__ = "reports"
    __table_args__ = (CheckConstraint("period_end >= period_start", name="period"),)

    site_id: Mapped[uuid.UUID] = fk("sites")
    requested_by: Mapped[uuid.UUID | None] = actor()
    report_type: Mapped[str50 | None]
    report_title: Mapped[str255 | None]
    period_start: Mapped[datetime | None]
    period_end: Mapped[datetime | None]
    # The snapshot in "summary" is the source of both formats, so no file is stored.
    report_format: Mapped[str20 | None]
    summary: Mapped[Json | None]
    coverage_summary: Mapped[Json | None]
    storage_reference: Mapped[str | None]
    classification: Mapped[str30 | None]
    status: Mapped[str30 | None]
    generated_at: Mapped[datetime | None]


class AuditLog(Identified, Base):
    """Append-only (database trigger). Write through app.services.audit only."""

    __tablename__ = "audit_logs"
    __table_args__ = (
        idx("audit_logs", "organization_id", "occurred_at"),
        idx("audit_logs", "resource_type", "resource_id"),
    )

    organization_id: Mapped[uuid.UUID] = fk("organizations", index=False)
    site_id: Mapped[uuid.UUID | None] = fk("sites")
    actor_id: Mapped[uuid.UUID | None] = fk("users")
    action: Mapped[str100]
    resource_type: Mapped[str100 | None]
    resource_id: Mapped[uuid.UUID | None]
    result: Mapped[str30 | None]
    previous_values: Mapped[Json | None]
    new_values: Mapped[Json | None]
    source_ip: Mapped[inet | None]
    correlation_id: Mapped[str100 | None]
    occurred_at: Mapped[datetime] = mapped_column(server_default=func.now())
