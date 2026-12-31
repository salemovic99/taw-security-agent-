"""Notifications inside the application.

A job looks regularly for events that somebody should know about. Each event has a key, and the database accepts
a key only once for each person. The job can therefore be repeated or interrupted without sending anything twice.
"""

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Literal, get_args
from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.db.base import SEVERITIES
from app.domain.access import Access
from app.domain.inventory import integration_health
from app.domain.lifecycle import CLOSED, UNFINISHED_TASKS
from app.models.findings import FindingHistory, RiskException, SecurityFinding
from app.models.identity import Site, User
from app.models.integrations import Integration
from app.models.operations import Notification, NotificationSetting
from app.models.remediation import RemediationTask
from app.services import audit, identity

READ = "notifications:read"
CHANNEL = "in_app"
DEFAULT_SEVERITY = "high"
# How far back the job looks. Longer interruptions of the worker lose events of the past, but not current states.
LOOK_BACK = timedelta(days=2)
ENDING_SOON = timedelta(days=7)
BATCH = 1000

EventType = Literal[
    "finding_detected",
    "finding_reopened",
    "task_assigned",
    "task_overdue",
    "exception_requested",
    "exception_decided",
    "exception_ending",
    "integration_failing",
]


@dataclass(frozen=True)
class Rule:
    # Needed to receive the notification, and to read it later.
    permission: str
    # People with this permission receive it unless they switch it off. None: it concerns one person.
    responsible: str | None


RULES: dict[str, Rule] = {
    "finding_detected": Rule("findings:read", "findings:triage"),
    "finding_reopened": Rule("findings:read", "findings:triage"),
    "task_assigned": Rule("remediation:read", None),
    "task_overdue": Rule("remediation:read", None),
    "exception_requested": Rule("risk_exceptions:read", "risk_exceptions:approve"),
    "exception_decided": Rule("risk_exceptions:read", None),
    "exception_ending": Rule("risk_exceptions:read", None),
    "integration_failing": Rule("integrations:read", "integrations:manage"),
}


@dataclass(frozen=True)
class Event:
    type: EventType
    site_id: UUID
    key: str
    title: str
    message: str
    severity: str | None = None
    finding_id: UUID | None = None
    task_id: UUID | None = None
    # Only this person, or everybody except the person who caused it.
    recipient_id: UUID | None = None
    caused_by: UUID | None = None


@dataclass(frozen=True)
class Preferences:
    is_enabled: bool
    minimum_severity: str
    events: dict[str, bool]

    def want(self, event: Event) -> bool:
        if not self.is_enabled or not self.events[event.type]:
            return False
        if event.severity is None:
            return True
        return SEVERITIES.index(event.severity) <= SEVERITIES.index(self.minimum_severity)


def preferences(access: Access, site_id: UUID, setting: NotificationSetting | None) -> Preferences:
    """What the person has chosen. Everything else follows from the person's responsibilities."""
    events = {
        name: rule.responsible is None or access.allows(rule.responsible, site_id) for name, rule in RULES.items()
    }
    if setting is None:
        return Preferences(True, DEFAULT_SEVERITY, events)
    chosen = {name: bool(value) for name, value in (setting.event_preferences or {}).items() if name in RULES}
    return Preferences(setting.is_enabled, setting.minimum_severity or DEFAULT_SEVERITY, events | chosen)


def save_preferences(
    db: Session, actor: User, site_id: UUID, *, is_enabled: bool, minimum_severity: str, events: dict[str, bool]
) -> NotificationSetting:
    values = {"is_enabled": is_enabled, "minimum_severity": minimum_severity, "event_preferences": events}
    setting = db.scalars(
        insert(NotificationSetting)
        .values(user_id=actor.id, site_id=site_id, channel=CHANNEL, **values)
        .on_conflict_do_update(
            index_elements=["user_id", "site_id", "channel"], set_=values | {"updated_at": func.now()}
        )
        .returning(NotificationSetting),
        execution_options={"populate_existing": True},
    ).one()
    audit.record(
        db,
        organization_id=actor.organization_id,
        site_id=site_id,
        actor_id=actor.id,
        action="notification_settings.updated",
        resource_type="notification_setting",
        resource_id=setting.id,
        new=values,
    )
    return setting


# --- Events ------------------------------------------------------------------


def _finding_events(db: Session, since: datetime) -> Iterable[Event]:
    rows = db.execute(
        select(FindingHistory, SecurityFinding)
        .join(SecurityFinding, SecurityFinding.id == FindingHistory.finding_id)
        .where(
            FindingHistory.changed_at >= since,
            FindingHistory.new_status.in_(("new", "reopened")),
            SecurityFinding.status.not_in(CLOSED),
        )
    )
    for change, finding in rows:
        again = change.new_status == "reopened"
        yield Event(
            "finding_reopened" if again else "finding_detected",
            finding.site_id,
            str(change.id),
            f"{'Finding reopened' if again else 'New finding'}: {finding.title}",
            f"{finding.finding_code}, severity {finding.severity}.",
            severity=finding.severity,
            finding_id=finding.id,
            caused_by=change.actor_id,
        )


def _task_events(db: Session, since: datetime, now: datetime) -> Iterable[Event]:
    rows = db.execute(
        select(RemediationTask, SecurityFinding.site_id)
        .join(SecurityFinding, SecurityFinding.id == RemediationTask.finding_id)
        .where(RemediationTask.assigned_to.is_not(None), RemediationTask.status.in_(UNFINISHED_TASKS))
    )
    for task, site_id in rows:
        if task.updated_at >= since and task.status != "completed" and task.created_by != task.assigned_to:
            yield Event(
                "task_assigned",
                site_id,
                f"{task.id}:{task.assigned_to}",
                f"Task assigned to you: {task.title}",
                f"{task.task_code}.",
                task_id=task.id,
                recipient_id=task.assigned_to,
            )
        if task.due_at and task.due_at < now:
            yield Event(
                "task_overdue",
                site_id,
                f"{task.id}:{task.due_at.isoformat()}",  # a new date can become overdue again
                f"Task overdue: {task.title}",
                f"{task.task_code}.",
                task_id=task.id,
                recipient_id=task.assigned_to,
            )


def _exception_events(db: Session, since: datetime, now: datetime) -> Iterable[Event]:
    rows = db.execute(
        select(RiskException, SecurityFinding)
        .join(SecurityFinding, SecurityFinding.id == RiskException.finding_id)
        .where(RiskException.status.in_(("requested", "approved")) | (RiskException.updated_at >= since))
    )
    for exception, finding in rows:
        subject = {"message": f"Finding {finding.finding_code}: {finding.title}", "finding_id": finding.id}
        if exception.status == "requested":
            yield Event(
                "exception_requested",
                finding.site_id,
                str(exception.id),
                "A risk exception needs a decision",
                caused_by=exception.requested_by,
                **subject,
            )
            continue
        if exception.updated_at >= since:
            yield Event(
                "exception_decided",
                finding.site_id,
                f"{exception.id}:{exception.status}",
                f"Your risk exception is now: {exception.status}",
                recipient_id=exception.requested_by,
                **subject,
            )
        if exception.status == "approved" and now < exception.expires_at <= now + ENDING_SOON:
            yield Event(
                "exception_ending",
                finding.site_id,
                str(exception.id),
                "Your risk exception ends within 7 days",
                recipient_id=exception.requested_by,
                **subject,
            )


def _integration_events(db: Session, now: datetime) -> Iterable[Event]:
    for item in db.scalars(select(Integration).where(Integration.is_enabled)):
        health = integration_health(
            is_enabled=item.is_enabled,
            last_outcome=item.status,
            last_success=item.last_success_at,
            interval_minutes=item.sync_interval_minutes,
            now=now,
        )
        if health in ("failing", "stale"):
            yield Event(
                "integration_failing",
                item.site_id,
                f"{item.id}:{item.last_success_at.isoformat() if item.last_success_at else 'never'}",  # once per outage
                f"Integration is not working: {item.name}",
                "Its information is no longer updated. Findings are not resolved because of this.",
            )


# --- Delivery ----------------------------------------------------------------


def deliver(db: Session, now: datetime) -> int:
    """Safe to repeat. The caller commits."""
    since = now - LOOK_BACK
    events = [
        *_finding_events(db, since),
        *_task_events(db, since, now),
        *_exception_events(db, since, now),
        *_integration_events(db, now),
    ]
    if not events:
        return 0
    organizations = dict(
        db.execute(
            select(Site.id, Site.organization_id).where(
                Site.id.in_({event.site_id for event in events}), Site.status == "active"
            )
        )
        .tuples()
        .all()
    )
    people = [
        (user, identity.load_access(db, user))
        for user in db.scalars(
            select(User).where(User.organization_id.in_(set(organizations.values())), User.is_active)
        ).all()
    ]
    settings = {
        (row.user_id, row.site_id): row
        for row in db.scalars(select(NotificationSetting).where(NotificationSetting.channel == CHANNEL))
    }
    wishes: dict[tuple[UUID, UUID], Preferences] = {}
    rows: list[dict[str, Any]] = []
    for event in events:
        organization_id = organizations.get(event.site_id)
        for user, access in people:
            if user.organization_id != organization_id or user.id == event.caused_by:
                continue
            if event.recipient_id and user.id != event.recipient_id:
                continue
            if not (access.allows(READ, event.site_id) and access.allows(RULES[event.type].permission, event.site_id)):
                continue
            place = (user.id, event.site_id)
            if place not in wishes:
                wishes[place] = preferences(access, event.site_id, settings.get(place))
            if wishes[place].want(event):
                rows.append(
                    {
                        "site_id": event.site_id,
                        "recipient_id": user.id,
                        "finding_id": event.finding_id,
                        "task_id": event.task_id,
                        "notification_type": event.type,
                        "channel": CHANNEL,
                        "title": event.title[:255],
                        "message": event.message,
                        "deduplication_key": f"{event.type}:{event.key}",
                        "delivery_status": "delivered",
                        "sent_at": now,
                    }
                )
    count = 0
    for start in range(0, len(rows), BATCH):
        count += len(
            db.scalars(
                insert(Notification)
                .values(rows[start : start + BATCH])
                .on_conflict_do_nothing(index_elements=["recipient_id", "channel", "deduplication_key"])
                .returning(Notification.id)
            ).all()
        )
    return count


assert set(RULES) == set(get_args(EventType))  # noqa: S101
