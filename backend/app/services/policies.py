"""Security policies and their versions. Functions flush but never commit."""

from datetime import datetime
from typing import Any
from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.errors import AppError
from app.models.identity import User
from app.models.policies import PolicyVersion, SecurityPolicy
from app.services import audit


def _record(db: Session, actor: User, policy: SecurityPolicy, action: str, **values: Any) -> None:
    audit.record(
        db,
        organization_id=actor.organization_id,
        site_id=policy.site_id,
        actor_id=actor.id,
        action=f"policy.{action}",
        resource_type="policy",
        resource_id=policy.id,
        **values,
    )


def create(
    db: Session, actor: User, site_id: UUID | None, values: dict[str, Any], content: dict[str, Any]
) -> SecurityPolicy:
    policy = SecurityPolicy(
        organization_id=actor.organization_id, site_id=site_id, owner_id=actor.id, status="draft", **values
    )
    try:
        with db.begin_nested():
            db.add(policy)
            db.flush()
    except IntegrityError as exc:
        raise AppError(409, "policy_exists", "A policy with this code already exists.") from exc
    _record(db, actor, policy, "created", new=values)
    add_version(db, actor, policy, content)
    return policy


def update(db: Session, actor: User, policy: SecurityPolicy, changes: dict[str, Any]) -> None:
    previous = {key: getattr(policy, key) for key in changes}
    for key, value in changes.items():
        setattr(policy, key, value)
    _record(db, actor, policy, "updated", previous=previous, new=changes)
    db.flush()


def retire(db: Session, actor: User, policy: SecurityPolicy) -> None:
    """Stops evaluations. Existing findings stay open until somebody closes them."""
    previous, policy.status = policy.status, "retired"
    _record(db, actor, policy, "retired", previous={"status": previous})
    db.flush()


def add_version(db: Session, actor: User, policy: SecurityPolicy, content: dict[str, Any]) -> PolicyVersion:
    """Versions never change. A correction is a new version."""
    if policy.status == "retired":
        raise AppError(409, "policy_retired", "The policy is retired.")
    if db.scalar(
        select(PolicyVersion.id).where(PolicyVersion.policy_id == policy.id, PolicyVersion.status == "draft")
    ):
        raise AppError(409, "draft_exists", "Publish or reject the current draft first.")
    latest = db.scalar(select(func.max(PolicyVersion.version)).where(PolicyVersion.policy_id == policy.id))
    version = PolicyVersion(
        policy_id=policy.id, version=(latest or 0) + 1, status="draft", created_by=actor.id, **content
    )
    db.add(version)
    db.flush()
    _record(db, actor, policy, "version_created", new=content | {"version": version.version})
    return version


def decide(
    db: Session, actor: User, policy: SecurityPolicy, version: PolicyVersion, *, publish: bool, now: datetime
) -> None:
    if version.status != "draft" or policy.status == "retired":
        raise AppError(409, "not_a_draft", "Only drafts of a policy in use can be decided.")
    if publish:
        if version.created_by == actor.id:
            raise AppError(409, "own_version", "Somebody else must approve your version.")
        for old in db.scalars(
            select(PolicyVersion).where(PolicyVersion.policy_id == policy.id, PolicyVersion.status == "published")
        ):
            old.status = "superseded"
        version.approved_by = actor.id
        version.published_at = now
        policy.status = "active"
    version.status = "published" if publish else "rejected"
    db.flush()
    action = "version_published" if publish else "version_rejected"
    _record(db, actor, policy, action, new={"version": version.version})
