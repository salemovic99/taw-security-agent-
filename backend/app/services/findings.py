"""Findings: detection, deduplication and lifecycle. Functions flush but never commit."""

import hashlib
from datetime import datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.core.errors import AppError, not_found
from app.domain.lifecycle import FINDING_CHANGES, NEEDS_REASON, UNFINISHED_TASKS
from app.models.findings import FindingComment, FindingEvidence, FindingHistory, SecurityFinding
from app.models.identity import User
from app.models.integrations import Evidence
from app.models.remediation import RemediationTask
from app.services import audit

CLOCK_TOLERANCE = timedelta(minutes=5)


def new_code(prefix: str) -> str:
    return f"{prefix}-{uuid4().hex[:10].upper()}"


def set_status(
    db: Session,
    finding: SecurityFinding,
    status: str,
    *,
    action: str,
    now: datetime,
    actor_id: UUID | None = None,
    reason: str | None = None,
) -> None:
    """The only place that changes a status, so that every change is in the history."""
    db.add(
        FindingHistory(
            finding_id=finding.id,
            actor_id=actor_id,
            previous_status=finding.status if action != "detected" else None,
            new_status=status,
            action=action,
            reason=reason,
            changed_at=now,
        )
    )
    finding.status = status
    finding.resolved_at = now if status == "resolved" else None
    db.flush()


def link_evidence(
    db: Session, finding: SecurityFinding, evidence_id: UUID, kind: str, evaluation_id: UUID | None = None
) -> None:
    db.execute(
        insert(FindingEvidence)
        .values(
            finding_id=finding.id, evidence_id=evidence_id, evaluation_id=evaluation_id, relationship_type=kind
        )
        .on_conflict_do_nothing(index_elements=["finding_id", "evidence_id"])
    )


def detect(
    db: Session,
    *,
    site_id: UUID,
    asset_id: UUID,
    key: str,
    title: str,
    description: str,
    category: str,
    severity: str,
    confidence: str,
    source_type: str,
    evidence_id: UUID,
    observed_at: datetime,
    now: datetime,
    policy_version_id: UUID | None = None,
    vulnerability_match_id: UUID | None = None,
    evaluation_id: UUID | None = None,
) -> SecurityFinding:
    """Record a problem. The same problem on the same asset always updates the same finding.

    The caller holds the lock of the site.
    """
    fingerprint = hashlib.sha256(f"{source_type}|{asset_id}|{key}".encode()).hexdigest()
    finding = db.scalar(
        select(SecurityFinding)
        .where(SecurityFinding.site_id == site_id, SecurityFinding.fingerprint == fingerprint)
        .with_for_update()
    )
    if finding is None:
        finding = SecurityFinding(
            site_id=site_id,
            asset_id=asset_id,
            fingerprint=fingerprint,
            finding_code=new_code("F"),
            source_type=source_type,
            category=category,
            status="new",
            first_seen_at=observed_at,
            last_seen_at=observed_at,
            title=title[:255],
            severity=severity,
        )
        db.add(finding)
        db.flush()
        set_status(db, finding, "new", action="detected", now=now)
    elif finding.last_seen_at is None or observed_at > finding.last_seen_at:
        finding.occurrence_count += 1
        finding.last_seen_at = observed_at
    finding.title = title[:255]
    finding.description = description
    finding.severity = severity
    finding.confidence = confidence
    finding.policy_version_id = policy_version_id
    finding.vulnerability_match_id = vulnerability_match_id
    db.flush()
    link_evidence(db, finding, evidence_id, "detection", evaluation_id)

    # A false positive or an accepted risk stays as it was decided.
    if finding.status == "resolved" and finding.resolved_at and observed_at > finding.resolved_at:
        set_status(db, finding, "reopened", action="reopened", now=now, reason="The problem was detected again.")
    return finding


# --- Changes made by people ---------------------------------------------------


def _record(db: Session, actor: User, finding: SecurityFinding, action: str, **values: Any) -> None:
    audit.record(
        db,
        organization_id=actor.organization_id,
        site_id=finding.site_id,
        actor_id=actor.id,
        action=action,
        resource_type="finding",
        resource_id=finding.id,
        **values,
    )


def _check_resolution(db: Session, finding: SecurityFinding, evidence_id: UUID | None, now: datetime) -> UUID:
    if evidence_id is None:
        raise AppError(422, "evidence_required", "Choose the evidence that shows that the problem is solved.")
    evidence = db.scalar(select(Evidence).where(Evidence.id == evidence_id, Evidence.site_id == finding.site_id))
    if evidence is None:
        raise not_found("The evidence")
    if finding.asset_id and evidence.asset_id != finding.asset_id:
        raise AppError(422, "wrong_evidence", "The evidence belongs to another asset.")
    used = db.scalar(
        select(FindingEvidence.id).where(
            FindingEvidence.finding_id == finding.id, FindingEvidence.evidence_id == evidence.id
        )
    )
    is_newer = evidence.observed_at is not None and (
        finding.last_seen_at is None or evidence.observed_at > finding.last_seen_at
    )
    if used or not is_newer:
        raise AppError(422, "evidence_not_new", "The evidence must be newer than the last detection.")
    if evidence.observed_at and evidence.observed_at > now + CLOCK_TOLERANCE:
        raise AppError(422, "evidence_in_future", "The evidence has a date in the future.")
    unfinished = db.scalar(
        select(func.count())
        .select_from(RemediationTask)
        .where(RemediationTask.finding_id == finding.id, RemediationTask.status.in_(UNFINISHED_TASKS))
    )
    if unfinished:
        raise AppError(409, "tasks_unfinished", "Verify or cancel all remediation tasks first.")
    return evidence.id


def change_status(
    db: Session,
    actor: User,
    finding: SecurityFinding,
    status: str,
    *,
    reason: str | None,
    evidence_id: UUID | None,
    now: datetime,
) -> None:
    """The caller has checked the permission that FINDING_CHANGES names."""
    previous = finding.status
    if status not in FINDING_CHANGES[previous]:
        raise AppError(409, "invalid_transition", f"A finding cannot go from '{previous}' to '{status}'.")
    if status in NEEDS_REASON and not reason:
        raise AppError(422, "reason_required", "Give a reason for this change.")
    if status == "resolved":
        link_evidence(db, finding, _check_resolution(db, finding, evidence_id, now), "resolution")
    set_status(db, finding, status, action="status_changed", now=now, actor_id=actor.id, reason=reason)
    _record(
        db,
        actor,
        finding,
        "finding.status_changed",
        previous={"status": previous},
        new={"status": status, "reason": reason},
    )


def update(db: Session, actor: User, finding: SecurityFinding, changes: dict[str, Any]) -> None:
    owner_id = changes.get("owner_id")
    if owner_id and not db.scalar(
        select(User.id).where(User.id == owner_id, User.organization_id == actor.organization_id, User.is_active)
    ):
        raise not_found("The owner")
    previous = {key: getattr(finding, key) for key in changes}
    for key, value in changes.items():
        setattr(finding, key, value)
    _record(db, actor, finding, "finding.updated", previous=previous, new=changes)
    db.flush()


def add_comment(db: Session, actor: User, finding: SecurityFinding, text: str) -> FindingComment:
    comment = FindingComment(finding_id=finding.id, user_id=actor.id, comment=text)
    db.add(comment)
    db.flush()
    # The text itself stays out of the audit log, which can never be corrected.
    _record(db, actor, finding, "finding.commented", new={"comment_id": comment.id})
    return comment
