"""Remediation tasks. Functions flush but never commit."""

from datetime import datetime
from typing import Any
from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.errors import AppError, not_found
from app.domain.lifecycle import CAN_BE_REMEDIATED, TASK_CHANGES
from app.models.findings import SecurityFinding
from app.models.identity import User
from app.models.integrations import Evidence
from app.models.remediation import RemediationTask, RemediationTaskHistory
from app.services import audit, findings, identity

WORK = "remediation:work"
MANAGE = "remediation:manage"


def assignees(db: Session, organization_id: UUID, site_id: UUID) -> list[User]:
    """People whose role lets them work on tasks of the site."""
    users = db.scalars(
        select(User).where(User.organization_id == organization_id, User.is_active).order_by(User.display_name)
    )
    return [user for user in users if identity.load_access(db, user).allows(WORK, site_id)]


def _check_assignee(db: Session, actor: User, finding: SecurityFinding, user_id: UUID | None) -> None:
    if user_id is None:
        return
    user = identity.get_user(db, actor.organization_id, user_id)
    if not user.is_active or not identity.load_access(db, user).allows(WORK, finding.site_id):
        raise AppError(422, "cannot_be_assigned", "This person may not work on tasks of this site.")


def _record(
    db: Session,
    actor: User,
    task: RemediationTask,
    finding: SecurityFinding,
    action: str,
    *,
    previous: dict[str, Any] | None = None,
    new: dict[str, Any] | None = None,
) -> None:
    audit.record(
        db,
        organization_id=actor.organization_id,
        site_id=finding.site_id,
        actor_id=actor.id,
        action=f"remediation_task.{action}",
        resource_type="remediation_task",
        resource_id=task.id,
        previous=previous,
        new=new,
    )


def _set_status(
    db: Session, actor: User, task: RemediationTask, status: str, comment: str | None, now: datetime
) -> None:
    db.add(
        RemediationTaskHistory(
            task_id=task.id,
            actor_id=actor.id,
            previous_status=task.status,
            new_status=status,
            comment=comment,
            occurred_at=now,
        )
    )
    task.status = status
    db.flush()


def create(
    db: Session, actor: User, finding: SecurityFinding, values: dict[str, Any], now: datetime
) -> RemediationTask:
    if finding.status not in CAN_BE_REMEDIATED:
        raise AppError(409, "not_confirmed", "Tasks can be added only to confirmed findings.")
    _check_assignee(db, actor, finding, values.get("assigned_to"))
    task = RemediationTask(
        finding_id=finding.id, task_code=findings.new_code("T"), created_by=actor.id, status=None, **values
    )
    db.add(task)
    db.flush()
    _set_status(db, actor, task, "open", None, now)
    if finding.status == "confirmed":
        findings.set_status(
            db,
            finding,
            "remediation_planned",
            action="task_created",
            now=now,
            actor_id=actor.id,
            reason=task.task_code,
        )
    _record(db, actor, task, finding, "created", new=values)
    return task


def update(
    db: Session, actor: User, task: RemediationTask, finding: SecurityFinding, changes: dict[str, Any]
) -> None:
    if not TASK_CHANGES[task.status or "open"]:
        raise AppError(409, "task_closed", "A finished task cannot be changed.")
    _check_assignee(db, actor, finding, changes.get("assigned_to"))
    previous = {key: getattr(task, key) for key in changes}
    for key, value in changes.items():
        setattr(task, key, value)
    _record(db, actor, task, finding, "updated", previous=previous, new=changes)
    db.flush()


def change_status(
    db: Session,
    actor: User,
    task: RemediationTask,
    finding: SecurityFinding,
    status: str,
    *,
    comment: str | None,
    evidence_id: UUID | None,
    may_manage: bool,
    now: datetime,
) -> None:
    """The caller has checked the permission that TASK_CHANGES names."""
    previous = task.status or "open"
    permission = TASK_CHANGES[previous].get(status)
    if permission is None:
        raise AppError(409, "invalid_transition", f"A task cannot go from '{previous}' to '{status}'.")
    if permission == WORK and task.assigned_to != actor.id and not may_manage:
        raise AppError(403, "not_assigned", "Only the assigned person can do this.")
    if status == "verified":
        completed_by = db.scalar(
            select(RemediationTaskHistory.actor_id)
            .where(RemediationTaskHistory.task_id == task.id, RemediationTaskHistory.new_status == "completed")
            .order_by(RemediationTaskHistory.occurred_at.desc())
            .limit(1)
        )
        if actor.id in (task.assigned_to, completed_by):
            raise AppError(409, "own_work", "Somebody else must verify your work.")
        if evidence_id:
            evidence = db.scalar(
                select(Evidence).where(Evidence.id == evidence_id, Evidence.site_id == finding.site_id)
            )
            if evidence is None:
                raise not_found("The evidence")
            if finding.asset_id and evidence.asset_id != finding.asset_id:
                raise AppError(422, "wrong_evidence", "The evidence belongs to another asset.")
        task.validation_evidence_id = evidence_id
        task.reviewed_by = actor.id
        task.verified_at = now
    elif status == "completed":
        task.completed_at = now
    elif status == "in_progress":
        task.started_at = task.started_at or now
        task.completed_at = None
    _set_status(db, actor, task, status, comment, now)
    _record(db, actor, task, finding, "status_changed", previous={"status": previous}, new={"status": status})

    def move(target: str) -> None:
        findings.set_status(
            db,
            finding,
            target,
            action=f"task_{status}",
            now=now,
            actor_id=actor.id,
            reason=task.task_code,
        )

    if status == "in_progress" and finding.status in ("remediation_planned", "awaiting_validation"):
        move("in_progress")
    elif status == "completed" and finding.status == "in_progress":
        remaining = db.scalar(
            select(func.count())
            .select_from(RemediationTask)
            .where(RemediationTask.finding_id == finding.id, RemediationTask.status.in_(("open", "in_progress")))
        )
        if not remaining:
            move("awaiting_validation")
