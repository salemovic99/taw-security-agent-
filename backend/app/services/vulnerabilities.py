"""Compares vendor advisories with installed versions.

A match by name and version is only a candidate. It becomes a finding after a
person has confirmed it.
"""

from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.domain.vulnerability import is_affected
from app.models.identity import User
from app.models.network import Asset, AssetSourceRecord, SoftwareInventory
from app.models.vulnerabilities import VulnerabilityAdvisory, VulnerabilityMatch
from app.services import audit, findings


@dataclass(frozen=True)
class _Installed:
    asset_id: UUID
    software_id: UUID | None  # None: firmware of the device itself
    vendor: str | None
    version: str | None
    evidence_id: UUID
    observed_at: datetime | None


def _installed(db: Session, site_id: UUID) -> dict[str, list[_Installed]]:
    products: dict[str, list[_Installed]] = defaultdict(list)
    in_use = (Asset.site_id == site_id, Asset.lifecycle_status.is_distinct_from("retired"))
    for item in db.scalars(
        select(SoftwareInventory).join(Asset, Asset.id == SoftwareInventory.asset_id).where(*in_use)
    ):
        products[item.product_name.casefold()].append(
            _Installed(item.asset_id, item.id, item.vendor, item.version, item.evidence_id, item.last_observed_at)
        )
    for asset, record in db.execute(
        select(Asset, AssetSourceRecord)
        .join(AssetSourceRecord, AssetSourceRecord.asset_id == Asset.id)
        .where(*in_use, Asset.model.is_not(None), Asset.firmware_version.is_not(None))
        .distinct(Asset.id)
        .order_by(Asset.id, AssetSourceRecord.observed_at.desc().nulls_last(), AssetSourceRecord.id)
    ).tuples():
        products[str(asset.model).casefold()].append(
            _Installed(asset.id, None, asset.vendor, asset.firmware_version, record.evidence_id, record.observed_at)
        )
    return products


def _finding(
    db: Session, site_id: UUID, advisory: VulnerabilityAdvisory, match: VulnerabilityMatch, now: datetime
) -> None:
    findings.detect(
        db,
        site_id=site_id,
        asset_id=match.asset_id,
        key=f"{advisory.id}|{match.software_inventory_id}",
        title=advisory.title or advisory.advisory_identifier,
        description=match.matching_reason or "",
        category="vulnerability",
        severity=advisory.severity or "medium",
        confidence=match.confidence or "medium",
        source_type="vulnerability",
        evidence_id=match.evidence_id,
        observed_at=match.last_observed_at or now,
        now=now,
        vulnerability_match_id=match.id,
    )


def correlate_site(db: Session, site_id: UUID, now: datetime) -> int:
    """Create or refresh matches. The caller holds the lock of the site. Returns the number of affected items."""
    products = _installed(db, site_id)
    existing = {
        (m.advisory_id, m.asset_id, m.software_inventory_id): m
        for m in db.scalars(
            select(VulnerabilityMatch)
            .join(Asset, Asset.id == VulnerabilityMatch.asset_id)
            .where(Asset.site_id == site_id)
        )
    }
    affected_count = 0
    for advisory in db.scalars(select(VulnerabilityAdvisory).where(VulnerabilityAdvisory.product.is_not(None))):
        for item in products.get(str(advisory.product).casefold(), []):
            if advisory.vendor and item.vendor and advisory.vendor.casefold() != item.vendor.casefold():
                continue
            affected = is_affected(item.version, advisory.affected_versions)
            match = existing.get((advisory.id, item.asset_id, item.software_id))
            if affected is False:
                if match:
                    # Not closed automatically: a finding needs a person and new evidence.
                    match.matching_reason = f"The installed version {item.version} is no longer affected."
                continue
            affected_count += 1
            if match is None:
                match = VulnerabilityMatch(
                    advisory_id=advisory.id,
                    asset_id=item.asset_id,
                    software_inventory_id=item.software_id,
                    review_status="pending",
                    first_observed_at=item.observed_at,
                )
                db.add(match)
            if match.review_status == "pending":
                match.match_status = "candidate" if affected else "insufficient_evidence"
                match.confidence = "medium" if affected else "low"
            match.evidence_id = item.evidence_id
            match.last_observed_at = item.observed_at
            match.matching_reason = (
                f"{advisory.product} {item.version} is in the affected range."
                if affected
                else f"{advisory.product} is installed, but its version cannot be compared with the advisory."
            )
            db.flush()
            if match.match_status == "confirmed" and affected:
                _finding(db, site_id, advisory, match, now)
    db.flush()
    return affected_count


def review(
    db: Session, actor: User, match: VulnerabilityMatch, site_id: UUID, status: str, now: datetime
) -> VulnerabilityMatch:
    previous = match.match_status
    match.match_status = status
    match.review_status = "reviewed"
    match.reviewed_by = actor.id
    if status == "confirmed":
        match.confidence = "high"
    db.flush()
    audit.record(
        db,
        organization_id=actor.organization_id,
        site_id=site_id,
        actor_id=actor.id,
        action="vulnerability_match.reviewed",
        resource_type="vulnerability_match",
        resource_id=match.id,
        previous={"match_status": previous},
        new={"match_status": status},
    )
    if status == "confirmed":
        _finding(db, site_id, db.get_one(VulnerabilityAdvisory, match.advisory_id), match, now)
    return match
