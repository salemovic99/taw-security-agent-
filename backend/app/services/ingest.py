"""Turns translated source records into inventory.

The caller holds a lock for the site, so two integrations cannot create the same
new device at the same time.
"""

import logging
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any
from uuid import UUID

from sqlalchemy import func, or_, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import DataError, IntegrityError
from sqlalchemy.orm import Session

from app.domain.inventory import conflicting, is_reliable_mac, zone_for_address
from app.domain.sanitize import content_hash, sanitize_configuration, sanitize_string
from app.integrations.base import (
    Adapter,
    AdvisoryData,
    AssetData,
    ComplianceData,
    ConfigurationData,
    EventData,
    InterfaceData,
    Item,
    LinkData,
    SoftwareData,
)
from app.models.integrations import ConfigurationSnapshot, Evidence, Integration, SecurityEvent
from app.models.network import (
    Asset,
    AssetCompliance,
    AssetInterface,
    AssetRelationship,
    AssetSourceRecord,
    NetworkZone,
    SoftwareInventory,
)
from app.models.vulnerabilities import VulnerabilityAdvisory
from app.services import evidence as evidence_service

logger = logging.getLogger("taw.ingest")

CLOCK_TOLERANCE = timedelta(minutes=5)


@dataclass
class Result:
    received: int = 0
    processed: int = 0
    rejected: int = 0
    unresolved_links: int = 0


@dataclass
class _Context:
    db: Session
    integration: Integration
    now: datetime
    zones: list[tuple[UUID, str | None]] = field(default_factory=list)


def ingest(
    db: Session, integration: Integration, adapter: Adapter, raws: list[dict[str, Any]], now: datetime
) -> Result:
    result = Result(received=len(raws))
    zones = db.execute(
        select(NetworkZone.id, NetworkZone.subnet).where(
            NetworkZone.site_id == integration.site_id, NetworkZone.status.is_distinct_from("retired")
        )
    )
    context = _Context(db, integration, now, [(row.id, row.subnet) for row in zones])

    links: list[tuple[LinkData, Evidence, datetime]] = []
    seen: set[str] = set()
    for raw in raws:
        try:
            item = adapter.normalize(raw)
            reference = f"{item.evidence_type}:{item.external_id}"
            if reference in seen:
                raise ValueError("duplicate record")
            if item.observed_at > now + CLOCK_TOLERANCE:
                # Accepting it would make every later, correct observation look old.
                raise ValueError("observed in the future")
            payload = {key: value for key, value in raw.items() if key not in adapter.volatile}
        except Exception as exc:
            # Only the type: the message could repeat source data.
            logger.warning("Rejected a record of integration %s: %s", integration.id, type(exc).__name__)
            result.rejected += 1
            continue
        try:
            with db.begin_nested():
                evidence = _store(context, item, reference, payload)
        except (DataError, IntegrityError) as exc:
            # The database refused the values. Any other error is a defect and fails the whole run.
            logger.warning("Could not store a record of integration %s: %s", integration.id, type(exc).__name__)
            result.rejected += 1
            continue
        seen.add(reference)
        result.processed += 1
        links.extend((link, evidence, item.observed_at) for link in item.links)

    # After all devices, because a link may point to a device that is listed later.
    for link, evidence, observed_at in links:
        if not _store_link(context, link, evidence, observed_at):
            result.unresolved_links += 1
    db.flush()
    return result


def _store(context: _Context, item: Item, reference: str, payload: dict[str, Any]) -> Evidence:
    db, integration = context.db, context.integration
    asset: Asset | None = None
    confidence = "unknown"
    if item.asset:
        asset, confidence = _reconcile(context, item.external_id, item.asset, item.observed_at)
    elif item.event:
        asset = _asset_by_hostname(context, item.event.hostname)

    configuration: list[str] | None = None
    if item.configuration:
        configuration = sanitize_configuration(item.configuration.text)
        payload = {key: value for key, value in payload.items() if value != item.configuration.text}
        payload["configuration"] = configuration

    evidence, is_new = evidence_service.store_collected(
        db,
        integration,
        reference=reference,
        evidence_type=item.evidence_type,
        payload=payload,
        observed_at=item.observed_at,
        collected_at=context.now,
        asset_id=asset.id if asset else None,
    )
    if asset and item.asset:
        _store_source_record(context, item, asset, evidence, confidence)
        for interface in item.asset.interfaces:
            _store_interface(context, asset, interface, item.observed_at)
        for software in item.asset.software:
            _store_software(context, asset, software, evidence, item.observed_at)
        if item.asset.compliance:
            _store_compliance(context, asset, item.asset.compliance, evidence, is_new, item.observed_at)
        if item.configuration and configuration is not None and is_new:
            _store_configuration(context, asset, item.configuration, configuration, evidence, item.observed_at)
    if item.event:
        _store_event(context, item, item.event, asset, evidence)
    if item.advisory:
        _store_advisory(context, item, item.advisory)
    return evidence


# --- Device identity ---------------------------------------------------------


def _macs(data: AssetData) -> set[str]:
    return {mac for mac in (data.mac, *(i.mac for i in data.interfaces)) if mac and is_reliable_mac(mac)}


def _only(candidates: list[Asset], data: AssetData, *, check_mac: bool = False) -> Asset | None:
    """The single candidate that does not contradict the record. Several candidates mean no match."""
    fitting = [
        asset
        for asset in candidates
        if not conflicting(asset.serial_number, data.serial_number)
        and not (
            check_mac
            and is_reliable_mac(asset.primary_mac)
            and is_reliable_mac(data.mac)
            and conflicting(asset.primary_mac, data.mac)
        )
    ]
    return fitting[0] if len(fitting) == 1 else None


def _asset_by_hostname(context: _Context, hostname: str | None) -> Asset | None:
    if not hostname:
        return None
    found = context.db.scalars(
        select(Asset)
        .where(
            Asset.site_id == context.integration.site_id, func.lower(Asset.hostname) == hostname.lower()
        )
        .limit(2)
    ).all()
    return found[0] if len(found) == 1 else None


def _find(context: _Context, external_id: str, data: AssetData) -> tuple[Asset | None, str]:
    """Strongest identifier first. An IP address is never used: addresses are reassigned."""
    db, site_id = context.db, context.integration.site_id
    known = db.scalar(
        select(Asset)
        .join(AssetSourceRecord, AssetSourceRecord.asset_id == Asset.id)
        .where(
            AssetSourceRecord.integration_id == context.integration.id,
            AssetSourceRecord.external_id == external_id,
        )
    )
    # A different serial number means the hardware behind the source's id was replaced.
    if known and not conflicting(known.serial_number, data.serial_number):
        return known, "high"

    in_site = select(Asset).where(Asset.site_id == site_id)
    if data.serial_number:
        same_serial = in_site.where(func.lower(Asset.serial_number) == data.serial_number.lower())
        if match := _only(list(db.scalars(same_serial)), data):
            return match, "high"
    if macs := _macs(data):
        owners = select(AssetInterface.asset_id).where(AssetInterface.mac_address.in_(macs))
        same_mac = in_site.where(or_(Asset.primary_mac.in_(macs), Asset.id.in_(owners)))
        if match := _only(list(db.scalars(same_mac)), data):
            return match, "high"
    if data.hostname:
        same_name = in_site.where(func.lower(Asset.hostname) == data.hostname.lower())
        if match := _only(list(db.scalars(same_name)), data, check_mac=True):
            return match, "medium"
    return None, "unknown"


_OBSERVED = {
    "hostname": "hostname",
    "vendor": "vendor",
    "model": "model",
    "serial_number": "serial_number",
    "primary_ip": "ip",
    "primary_mac": "mac",
    "operating_system": "operating_system",
    "os_version": "os_version",
    "firmware_version": "firmware_version",
    "availability_status": "availability_status",
}


def _reconcile(
    context: _Context, external_id: str, data: AssetData, observed_at: datetime
) -> tuple[Asset, str]:
    db = context.db
    asset, confidence = _find(context, external_id, data)
    if asset is None:
        confidence = "high" if data.serial_number or _macs(data) else "medium" if data.hostname else "low"
        asset = Asset(
            site_id=context.integration.site_id,
            display_name=data.name,
            asset_type=data.asset_type,
            identity_confidence=confidence,
            first_seen_at=observed_at,
        )
        db.add(asset)
    elif asset.asset_type == "unknown_device":
        asset.asset_type = data.asset_type

    # Newer observations replace older ones; older ones only fill gaps.
    newer = asset.last_seen_at is None or observed_at >= asset.last_seen_at
    old_ip = asset.primary_ip
    for column, source in _OBSERVED.items():
        value = getattr(data, source)
        if value is not None and (newer or getattr(asset, column) is None):
            setattr(asset, column, value)
    if newer:
        asset.last_seen_at = observed_at
    if asset.first_seen_at is None or observed_at < asset.first_seen_at:
        asset.first_seen_at = observed_at
    if data.managed is not None:
        asset.management_status = "managed" if data.managed else "unmanaged"

    # A zone chosen by a person stays until the device gets another address.
    if asset.zone_id is None or asset.primary_ip != old_ip:
        asset.zone_id = zone_for_address(asset.primary_ip, context.zones) or asset.zone_id
    db.flush()
    return asset, confidence


def _store_source_record(
    context: _Context, item: Item, asset: Asset, evidence: Evidence, confidence: str
) -> None:
    db = context.db
    record = db.scalar(
        select(AssetSourceRecord).where(
            AssetSourceRecord.integration_id == context.integration.id,
            AssetSourceRecord.external_id == item.external_id,
        )
    )
    if record is None:
        record = AssetSourceRecord(integration_id=context.integration.id, external_id=item.external_id)
        db.add(record)
    if record.asset_id != asset.id:
        record.asset_id = asset.id
        record.match_confidence = confidence
    record.evidence_id = evidence.id
    record.external_name = item.asset.name if item.asset else None
    record.observed_at = item.observed_at
    record.last_synced_at = context.now
    db.flush()


# --- Details -----------------------------------------------------------------


def _store_interface(context: _Context, asset: Asset, data: InterfaceData, observed_at: datetime) -> None:
    db = context.db
    interface = db.scalars(
        select(AssetInterface)
        .where(AssetInterface.asset_id == asset.id, AssetInterface.interface_name == data.name)
        .limit(1)
    ).first()
    if interface is None:
        interface = AssetInterface(asset_id=asset.id, interface_name=data.name)
        db.add(interface)
    elif interface.last_observed_at and interface.last_observed_at > observed_at:
        return
    interface.interface_type = data.type or interface.interface_type
    interface.mac_address = data.mac or interface.mac_address
    interface.ip_address = data.ip or interface.ip_address
    interface.link_status = data.link_status
    interface.speed_mbps = data.speed_mbps
    interface.zone_id = zone_for_address(interface.ip_address, context.zones)
    interface.last_observed_at = observed_at
    db.flush()


def _store_software(
    context: _Context, asset: Asset, data: SoftwareData, evidence: Evidence, observed_at: datetime
) -> None:
    db = context.db
    software = db.scalars(
        select(SoftwareInventory)
        .where(
            SoftwareInventory.asset_id == asset.id,
            SoftwareInventory.product_name == data.name,
            SoftwareInventory.vendor.is_not_distinct_from(data.vendor),
        )
        .limit(1)
    ).first()
    if software is None:
        software = SoftwareInventory(
            asset_id=asset.id,
            product_name=data.name,
            vendor=data.vendor,
            support_status="unknown",
            first_observed_at=observed_at,
        )
        db.add(software)
    elif software.last_observed_at and software.last_observed_at > observed_at:
        return
    software.version = data.version
    software.software_type = data.type
    software.evidence_id = evidence.id
    software.last_observed_at = observed_at
    db.flush()


def _store_compliance(
    context: _Context,
    asset: Asset,
    data: ComplianceData,
    evidence: Evidence,
    is_new: bool,
    observed_at: datetime,
) -> None:
    """A history: a new row for each change, otherwise only the time of the last confirmation moves."""
    db = context.db
    if not is_new:
        latest = db.scalars(
            select(AssetCompliance).where(AssetCompliance.evidence_id == evidence.id).limit(1)
        ).first()
        if latest is not None:
            latest.observed_at = latest.last_check_in = observed_at
            return
    db.add(
        AssetCompliance(
            asset_id=asset.id,
            integration_id=context.integration.id,
            evidence_id=evidence.id,
            last_check_in=observed_at,
            observed_at=observed_at,
            **data.model_dump(),
        )
    )
    db.flush()


def _store_configuration(
    context: _Context,
    asset: Asset,
    data: ConfigurationData,
    lines: list[str],
    evidence: Evidence,
    observed_at: datetime,
) -> None:
    db = context.db
    latest = db.scalar(
        select(func.max(ConfigurationSnapshot.snapshot_version)).where(
            ConfigurationSnapshot.asset_id == asset.id, ConfigurationSnapshot.configuration_type == data.type
        )
    )
    db.add(
        ConfigurationSnapshot(
            asset_id=asset.id,
            evidence_id=evidence.id,
            snapshot_version=(latest or 0) + 1,
            configuration_type=data.type,
            configuration_hash=content_hash(lines),
            sanitized_configuration={"lines": lines},
            review_status="pending",
            captured_at=observed_at,
        )
    )
    db.flush()


def _store_event(
    context: _Context, item: Item, data: EventData, asset: Asset | None, evidence: Evidence
) -> None:
    db = context.db
    existing = db.scalar(
        select(SecurityEvent).where(
            SecurityEvent.integration_id == context.integration.id,
            SecurityEvent.external_event_id == item.external_id,
        )
    )
    if existing:
        if existing.asset_id is None and asset:
            existing.asset_id = asset.id
            db.flush()
        return
    db.add(
        SecurityEvent(
            site_id=context.integration.site_id,
            integration_id=context.integration.id,
            asset_id=asset.id if asset else None,
            evidence_id=evidence.id,
            external_event_id=item.external_id,
            event_type=data.type,
            category=data.category,
            title=sanitize_string(data.title),
            severity=data.severity,
            status=data.status,
            observed_at=item.observed_at,
            received_at=context.now,
        )
    )
    db.flush()


def _store_advisory(context: _Context, item: Item, data: AdvisoryData) -> None:
    """Advisories are public and shared by all sites. An older version never replaces a newer one."""
    values = {
        "title": data.title,
        "description": data.description,
        "vendor": data.vendor,
        "product": data.product,
        "affected_versions": data.affected_versions,
        "severity": data.severity,
        "cvss_score": data.cvss_score,
        "reference_url": data.reference_url,
        "remediation_summary": data.remediation,
        "published_at": item.observed_at,
        "updated_at": data.updated_at or item.observed_at,
    }
    # One statement, because integrations of two sites can deliver the same advisory at the same time.
    statement = insert(VulnerabilityAdvisory).values(
        source=context.integration.integration_type, advisory_identifier=item.external_id[:100], **values
    )
    context.db.execute(
        statement.on_conflict_do_update(
            index_elements=["source", "advisory_identifier"],
            set_=values,
            where=VulnerabilityAdvisory.updated_at.is_(None)
            | (VulnerabilityAdvisory.updated_at <= statement.excluded.updated_at),
        )
    )


# --- Topology ----------------------------------------------------------------


def _store_link(context: _Context, link: LinkData, evidence: Evidence, observed_at: datetime) -> bool:
    db = context.db
    ends = dict(
        db.execute(
            select(AssetSourceRecord.external_id, AssetSourceRecord.asset_id).where(
                AssetSourceRecord.integration_id == context.integration.id,
                AssetSourceRecord.external_id.in_([link.source_id, link.destination_id]),
            )
        )
        .tuples()
        .all()
    )
    source, destination = ends.get(link.source_id), ends.get(link.destination_id)
    if source is None or destination is None or source == destination:
        return False

    def port(asset_id: UUID, name: str | None) -> UUID | None:
        if name is None:
            return None
        return db.scalars(
            select(AssetInterface.id)
            .where(AssetInterface.asset_id == asset_id, AssetInterface.interface_name == name)
            .limit(1)
        ).first()

    source_port, destination_port = port(source, link.source_port), port(destination, link.destination_port)
    relationship = db.scalars(
        select(AssetRelationship)
        .where(
            AssetRelationship.source_asset_id == source,
            AssetRelationship.destination_asset_id == destination,
            AssetRelationship.relationship_type == link.type,
            AssetRelationship.source_interface_id.is_not_distinct_from(source_port),
            AssetRelationship.destination_interface_id.is_not_distinct_from(destination_port),
        )
        .limit(1)
    ).first()
    if relationship is None:
        relationship = AssetRelationship(
            site_id=context.integration.site_id,
            source_asset_id=source,
            destination_asset_id=destination,
            relationship_type=link.type,
            source_interface_id=source_port,
            destination_interface_id=destination_port,
            first_seen_at=observed_at,
            verification_status="inferred" if link.inferred else "observed",
        )
        db.add(relationship)
    # A person's decision (verified or rejected) is never overwritten.
    elif relationship.verification_status == "inferred" and not link.inferred:
        relationship.verification_status = "observed"
    relationship.evidence_id = evidence.id
    relationship.confidence = link.confidence
    relationship.last_seen_at = observed_at
    db.flush()
    return True
