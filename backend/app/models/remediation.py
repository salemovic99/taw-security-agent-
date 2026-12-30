"""Module G: remediation management (tables 33-34)."""

import uuid
from datetime import datetime

from sqlalchemy import func
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import (
    Base,
    Identified,
    Timestamps,
    actor,
    fk,
    idx,
    one_of,
    str20,
    str30,
    str50,
    str100,
    str255,
)


class RemediationTask(Identified, Timestamps, Base):
    __tablename__ = "remediation_tasks"
    __table_args__ = (
        idx("remediation_tasks", "status", "due_at"),
        one_of("priority", ("critical", "high", "medium", "low")),
    )

    finding_id: Mapped[uuid.UUID] = fk("security_findings")
    task_code: Mapped[str50] = mapped_column(unique=True)
    title: Mapped[str255]
    description: Mapped[str | None]
    recommended_action: Mapped[str | None]
    assigned_to: Mapped[uuid.UUID | None] = fk("users")
    created_by: Mapped[uuid.UUID | None] = actor()
    reviewed_by: Mapped[uuid.UUID | None] = actor()
    priority: Mapped[str20 | None]
    status: Mapped[str30 | None]
    change_ticket_reference: Mapped[str100 | None]
    validation_evidence_id: Mapped[uuid.UUID | None] = fk("evidence", index=False)
    due_at: Mapped[datetime | None]
    started_at: Mapped[datetime | None]
    completed_at: Mapped[datetime | None]
    verified_at: Mapped[datetime | None]


class RemediationTaskHistory(Identified, Base):
    """Append-only (database trigger)."""

    __tablename__ = "remediation_task_history"
    __table_args__ = (idx("remediation_task_history", "task_id", "occurred_at"),)

    task_id: Mapped[uuid.UUID] = fk("remediation_tasks", index=False)
    actor_id: Mapped[uuid.UUID | None] = actor()
    previous_status: Mapped[str30 | None]
    new_status: Mapped[str30 | None]
    comment: Mapped[str | None]
    occurred_at: Mapped[datetime] = mapped_column(server_default=func.now())
