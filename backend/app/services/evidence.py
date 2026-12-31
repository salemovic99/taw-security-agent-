"""Evidence storage. Everything is sanitized here, whatever its source."""

import json
from datetime import datetime
from typing import Any
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.errors import AppError, not_found
from app.domain.sanitize import content_hash, sanitize
from app.models.identity import User
from app.models.integrations import Evidence, Integration
from app.models.network import Asset
from app.services import audit

MAX_SUBMISSION_BYTES = 256 * 1024


def store_collected(
    db: Session,
    integration: Integration,
    *,
    reference: str,
    evidence_type: str,
    payload: dict[str, Any],
    observed_at: datetime,
    collected_at: datetime,
    asset_id: UUID | None,
) -> tuple[Evidence, bool]:
    """Store a source record, unless the latest one says the same. Returns the evidence and whether it is new."""
    cleaned = sanitize(payload)
    digest = content_hash(cleaned)
    latest = db.scalar(
        select(Evidence)
        .where(Evidence.integration_id == integration.id, Evidence.source_record_reference == reference)
        .order_by(Evidence.collected_at.desc())
        .limit(1)
    )
    if latest is not None and latest.content_hash == digest:
        if latest.asset_id is None and asset_id is not None:
            latest.asset_id = asset_id  # identified only now; the database allows this once
            db.flush()
        if latest.asset_id == asset_id:
            return latest, False
    evidence = Evidence(
        site_id=integration.site_id,
        integration_id=integration.id,
        asset_id=asset_id,
        source_record_reference=reference,
        evidence_type=evidence_type,
        content_hash=digest,
        sanitized_payload=cleaned,
        classification="internal",
        observed_at=observed_at,
        collected_at=collected_at,
    )
    db.add(evidence)
    db.flush()
    return evidence, True


def submit(
    db: Session,
    actor: User,
    *,
    site_id: UUID,
    asset_id: UUID | None,
    evidence_type: str,
    classification: str,
    observed_at: datetime,
    payload: dict[str, Any],
) -> Evidence:
    """Evidence handed in by a person. The caller has already checked access to the site."""
    if len(json.dumps(payload).encode()) > MAX_SUBMISSION_BYTES:
        raise AppError(413, "too_large", "Evidence is limited to 256 KB.")
    if asset_id and not db.scalar(select(Asset.id).where(Asset.id == asset_id, Asset.site_id == site_id)):
        raise not_found("The asset")
    # People paste device configurations here, so the stricter rules apply to every text.
    cleaned = sanitize(payload, configuration=True)
    evidence = Evidence(
        site_id=site_id,
        asset_id=asset_id,
        submitted_by=actor.id,
        evidence_type=evidence_type,
        classification=classification,
        observed_at=observed_at,
        content_hash=content_hash(cleaned),
        sanitized_payload=cleaned,
    )
    db.add(evidence)
    db.flush()
    audit.record(
        db,
        organization_id=actor.organization_id,
        site_id=site_id,
        actor_id=actor.id,
        action="evidence.submitted",
        resource_type="evidence",
        resource_id=evidence.id,
        new={"evidence_type": evidence_type, "content_hash": evidence.content_hash},
    )
    return evidence
