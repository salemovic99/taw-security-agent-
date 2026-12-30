"""Audit records. They are written in the same transaction as the change they describe."""

from typing import Any
from uuid import UUID

from sqlalchemy.orm import Session

from app.core.correlation import correlation_id, source_ip
from app.domain.sanitize import sanitize
from app.models.operations import AuditLog


def record(
    db: Session,
    *,
    organization_id: UUID,
    action: str,
    actor_id: UUID | None = None,
    site_id: UUID | None = None,
    resource_type: str | None = None,
    resource_id: UUID | None = None,
    result: str = "success",
    previous: dict[str, Any] | None = None,
    new: dict[str, Any] | None = None,
) -> None:
    db.add(
        AuditLog(
            organization_id=organization_id,
            site_id=site_id,
            actor_id=actor_id,
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            result=result,
            previous_values=sanitize(previous),
            new_values=sanitize(new),
            source_ip=source_ip.get(),
            correlation_id=correlation_id.get(),
        )
    )
