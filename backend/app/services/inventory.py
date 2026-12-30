"""Changes made by people to sites, zones, assets and topology. Functions flush but never commit."""

from ipaddress import ip_network
from typing import Any
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.errors import AppError, not_found
from app.domain.inventory import zone_problem
from app.models.identity import Organization, Site, User
from app.models.network import Asset, AssetRelationship, AssetSourceRecord, NetworkZone
from app.services import audit

# Synchronization maintains these for devices that a source reports.
OBSERVED_FIELDS = frozenset(
    {
        "hostname",
        "vendor",
        "model",
        "serial_number",
        "primary_ip",
        "primary_mac",
        "operating_system",
        "os_version",
        "firmware_version",
    }
)


def _record(
    db: Session,
    actor: User,
    action: str,
    record: Any,
    site_id: UUID | None,
    *,
    previous: dict[str, Any] | None = None,
    new: dict[str, Any] | None = None,
) -> None:
    audit.record(
        db,
        organization_id=actor.organization_id,
        site_id=site_id,
        actor_id=actor.id,
        action=action,
        resource_type=action.split(".")[0],
        resource_id=record.id,
        previous=previous,
        new=new,
    )


def _apply(record: Any, changes: dict[str, Any]) -> dict[str, Any]:
    previous = {key: getattr(record, key) for key in changes}
    for key, value in changes.items():
        setattr(record, key, value)
    return previous


def update_organization(
    db: Session, actor: User, organization: Organization, changes: dict[str, Any]
) -> Organization:
    previous = _apply(organization, changes)
    _record(db, actor, "organization.updated", organization, None, previous=previous, new=changes)
    db.flush()
    return organization


def create_site(db: Session, actor: User, values: dict[str, Any]) -> Site:
    site = Site(organization_id=actor.organization_id, **values)
    try:
        with db.begin_nested():
            db.add(site)
            db.flush()
    except IntegrityError as exc:
        raise AppError(409, "site_exists", "A site with this code already exists.") from exc
    _record(db, actor, "site.created", site, site.id, new=values)
    return site


def update_site(db: Session, actor: User, site: Site, changes: dict[str, Any]) -> Site:
    previous = _apply(site, changes)
    _record(db, actor, "site.updated", site, site.id, previous=previous, new=changes)
    db.flush()
    return site


# --- Zones -------------------------------------------------------------------


def _check_zone(db: Session, zone: NetworkZone) -> None:
    problem = zone_problem(ip_network(zone.subnet) if zone.subnet else None, zone.gateway)
    if problem:
        raise AppError(422, "invalid_zone", problem)
    if zone.vlan_id is None or zone.status == "retired":
        return
    with db.no_autoflush:
        duplicate = db.scalar(
            select(NetworkZone.name)
            .where(
                NetworkZone.site_id == zone.site_id,
                NetworkZone.vlan_id == zone.vlan_id,
                NetworkZone.status.is_distinct_from("retired"),
                NetworkZone.id.is_distinct_from(zone.id),
            )
            .limit(1)
        )
    if duplicate:
        raise AppError(409, "vlan_in_use", f"VLAN {zone.vlan_id} is already used by the zone '{duplicate}'.")


def create_zone(db: Session, actor: User, values: dict[str, Any]) -> NetworkZone:
    zone = NetworkZone(status="active", **values)
    _check_zone(db, zone)
    db.add(zone)
    db.flush()
    _record(db, actor, "network_zone.created", zone, zone.site_id, new=values)
    return zone


def update_zone(db: Session, actor: User, zone: NetworkZone, changes: dict[str, Any]) -> NetworkZone:
    with db.no_autoflush:
        previous = _apply(zone, changes)
        _check_zone(db, zone)
    _record(db, actor, "network_zone.updated", zone, zone.site_id, previous=previous, new=changes)
    db.flush()
    return zone


# --- Assets ------------------------------------------------------------------


def _check_references(db: Session, actor: User, site_id: UUID, values: dict[str, Any]) -> None:
    if (zone_id := values.get("zone_id")) and not db.scalar(
        select(NetworkZone.id).where(NetworkZone.id == zone_id, NetworkZone.site_id == site_id)
    ):
        raise not_found("The zone")
    if (owner_id := values.get("owner_id")) and not db.scalar(
        select(User.id).where(User.id == owner_id, User.organization_id == actor.organization_id)
    ):
        raise not_found("The owner")


def create_asset(db: Session, actor: User, values: dict[str, Any]) -> Asset:
    _check_references(db, actor, values["site_id"], values)
    # Entered by hand and not confirmed by any source yet.
    asset = Asset(identity_confidence="low", **values)
    db.add(asset)
    db.flush()
    _record(db, actor, "asset.created", asset, asset.site_id, new=values)
    return asset


def update_asset(db: Session, actor: User, asset: Asset, changes: dict[str, Any]) -> Asset:
    if changes.keys() & OBSERVED_FIELDS and db.scalar(
        select(AssetSourceRecord.id).where(AssetSourceRecord.asset_id == asset.id).limit(1)
    ):
        raise AppError(
            409, "maintained_by_source", "An integration maintains these details. Correct them in the source system."
        )
    _check_references(db, actor, asset.site_id, changes)
    previous = _apply(asset, changes)
    _record(db, actor, "asset.updated", asset, asset.site_id, previous=previous, new=changes)
    db.flush()
    return asset


def review_relationship(
    db: Session, actor: User, relationship: AssetRelationship, status: str
) -> AssetRelationship:
    previous = _apply(relationship, {"verification_status": status})
    _record(
        db,
        actor,
        "asset_relationship.reviewed",
        relationship,
        relationship.site_id,
        previous=previous,
        new={"verification_status": status},
    )
    db.flush()
    return relationship
