"""Module B: network infrastructure (tables 08-14)."""

import uuid
from datetime import datetime

from sqlalchemy import CheckConstraint, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import (
    CONFIDENCES,
    Base,
    Identified,
    Json,
    Timestamps,
    between,
    bigint,
    cidr,
    fk,
    idx,
    inet,
    macaddr,
    one_of,
    same_site,
    smallint,
    str20,
    str30,
    str50,
    str100,
    str150,
    str255,
)


class NetworkZone(Identified, Timestamps, Base):
    __tablename__ = "network_zones"
    __table_args__ = (UniqueConstraint("site_id", "id"), between("vlan_id", 1, 4094))

    site_id: Mapped[uuid.UUID] = fk("sites", index=False)
    name: Mapped[str100]
    vlan_id: Mapped[int | None]
    subnet: Mapped[cidr | None]
    gateway: Mapped[inet | None]
    zone_type: Mapped[str50 | None]
    purpose: Mapped[str | None]
    trust_level: Mapped[str30 | None]
    status: Mapped[str20 | None]


class Asset(Identified, Timestamps, Base):
    __tablename__ = "assets"
    __table_args__ = (
        UniqueConstraint("site_id", "id"),
        same_site("zone_id", "network_zones"),
        between("criticality", 0, 100),
        one_of("identity_confidence", CONFIDENCES),
    )

    site_id: Mapped[uuid.UUID] = fk("sites", index=False)
    zone_id: Mapped[uuid.UUID | None] = mapped_column(index=True)
    asset_tag: Mapped[str100 | None]
    display_name: Mapped[str150]
    hostname: Mapped[str255 | None] = mapped_column(index=True)
    asset_type: Mapped[str50]
    vendor: Mapped[str100 | None]
    model: Mapped[str150 | None]
    serial_number: Mapped[str150 | None]
    primary_ip: Mapped[inet | None] = mapped_column(index=True)
    primary_mac: Mapped[macaddr | None] = mapped_column(index=True)
    operating_system: Mapped[str100 | None]
    os_version: Mapped[str100 | None]
    firmware_version: Mapped[str100 | None]
    owner_id: Mapped[uuid.UUID | None] = fk("users")
    physical_location: Mapped[str150 | None]
    criticality: Mapped[smallint | None]
    management_status: Mapped[str30 | None]
    lifecycle_status: Mapped[str30 | None]
    availability_status: Mapped[str30 | None]
    identity_confidence: Mapped[str20 | None]
    first_seen_at: Mapped[datetime | None]
    last_seen_at: Mapped[datetime | None]
    metadata_: Mapped[Json | None] = mapped_column("metadata")


class AssetInterface(Identified, Timestamps, Base):
    __tablename__ = "asset_interfaces"

    asset_id: Mapped[uuid.UUID] = fk("assets")
    zone_id: Mapped[uuid.UUID | None] = fk("network_zones")
    interface_name: Mapped[str100 | None]
    interface_type: Mapped[str30 | None]
    mac_address: Mapped[macaddr | None]
    ip_address: Mapped[inet | None]
    link_status: Mapped[str20 | None]
    speed_mbps: Mapped[bigint | None]
    duplex: Mapped[str20 | None]
    description: Mapped[str | None]
    last_observed_at: Mapped[datetime | None]


class AssetRelationship(Identified, Base):
    __tablename__ = "asset_relationships"
    __table_args__ = (
        same_site("source_asset_id", "assets"),
        CheckConstraint("source_asset_id <> destination_asset_id", name="distinct_assets"),
        one_of("verification_status", ("observed", "inferred", "verified", "rejected")),
        one_of("confidence", CONFIDENCES),
    )

    site_id: Mapped[uuid.UUID] = fk("sites")
    source_asset_id: Mapped[uuid.UUID] = mapped_column(index=True)
    # May belong to another site (for example an HQ to branch VPN link).
    destination_asset_id: Mapped[uuid.UUID] = fk("assets")
    source_interface_id: Mapped[uuid.UUID | None] = fk("asset_interfaces", index=False)
    destination_interface_id: Mapped[uuid.UUID | None] = fk("asset_interfaces", index=False)
    relationship_type: Mapped[str50 | None]
    evidence_id: Mapped[uuid.UUID] = fk("evidence", index=False)
    confidence: Mapped[str20 | None]
    verification_status: Mapped[str30]
    first_seen_at: Mapped[datetime | None]
    last_seen_at: Mapped[datetime | None]


class AssetSourceRecord(Identified, Base):
    __tablename__ = "asset_source_records"
    __table_args__ = (
        UniqueConstraint("integration_id", "external_id"),
        one_of("match_confidence", CONFIDENCES),
    )

    asset_id: Mapped[uuid.UUID] = fk("assets")
    integration_id: Mapped[uuid.UUID] = fk("integrations", index=False)
    external_id: Mapped[str255]
    external_name: Mapped[str255 | None]
    evidence_id: Mapped[uuid.UUID] = fk("evidence", index=False)
    observed_at: Mapped[datetime | None]
    last_synced_at: Mapped[datetime | None]
    match_confidence: Mapped[str20 | None]


class SoftwareInventory(Identified, Base):
    __tablename__ = "software_inventory"

    asset_id: Mapped[uuid.UUID] = fk("assets")
    evidence_id: Mapped[uuid.UUID] = fk("evidence", index=False)
    product_name: Mapped[str255]
    vendor: Mapped[str150 | None]
    version: Mapped[str100 | None]
    software_type: Mapped[str30 | None]
    support_status: Mapped[str30 | None]
    installed_at: Mapped[datetime | None]
    first_observed_at: Mapped[datetime | None]
    last_observed_at: Mapped[datetime | None]


class AssetCompliance(Identified, Base):
    __tablename__ = "asset_compliance"
    __table_args__ = (
        idx("asset_compliance", "asset_id", "observed_at"),
        one_of(
            "compliance_status", ("compliant", "noncompliant", "unknown", "stale", "not_applicable")
        ),
    )

    asset_id: Mapped[uuid.UUID] = fk("assets", index=False)
    integration_id: Mapped[uuid.UUID] = fk("integrations", index=False)
    evidence_id: Mapped[uuid.UUID] = fk("evidence", index=False)
    enrollment_status: Mapped[str30 | None]
    compliance_status: Mapped[str30] = mapped_column(default="unknown", server_default="unknown")
    protection_status: Mapped[str30 | None]
    firewall_status: Mapped[str30 | None]
    encryption_status: Mapped[str30 | None]
    update_status: Mapped[str30 | None]
    last_check_in: Mapped[datetime | None]
    observed_at: Mapped[datetime | None]
