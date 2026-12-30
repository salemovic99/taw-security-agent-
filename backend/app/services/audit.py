"""Audit records. They are written in the same transaction as the change they describe."""

import re
from typing import Any
from uuid import UUID

from sqlalchemy.orm import Session

from app.core.correlation import correlation_id, source_ip
from app.models.operations import AuditLog

_SECRET_KEY = re.compile(
    r"password|passwd|secret|token|api[_-]?key|authorization|cookie|credential|private[_-]?key", re.I
)


def sanitize(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            str(key): "[redacted]" if _SECRET_KEY.search(str(key)) else sanitize(item)
            for key, item in value.items()
        }
    if isinstance(value, (list, tuple, set, frozenset)):
        return [sanitize(item) for item in value]
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    return str(value)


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
