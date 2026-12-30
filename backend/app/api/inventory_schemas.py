"""Request and response bodies of the inventory and integration endpoints.

In the ...Update models an omitted field stays unchanged. Fields that cannot be
empty have a placeholder default and reject null.
"""

from datetime import datetime
from ipaddress import ip_network
from typing import Annotated, Any, Literal
from uuid import UUID
from zoneinfo import available_timezones

from pydantic import AfterValidator, AwareDatetime, Field, StringConstraints

from app.api.schemas import In, Out
from app.domain.inventory import AssetType, Freshness, Health, ManagementStatus, ZoneType
from app.integrations.base import Ip, Mac


def _text(length: int) -> Any:
    return Annotated[str, StringConstraints(min_length=1, max_length=length)]


def _timezone(value: str) -> str:
    if value not in available_timezones():
        raise ValueError("unknown time zone")
    return value


Name = _text(150)
Text50 = _text(50)
Text100 = _text(100)
Text255 = _text(255)
Description = _text(2000)
Code = Annotated[str, StringConstraints(pattern=r"^[A-Z0-9][A-Z0-9_-]{0,29}$")]
Timezone = Annotated[str, AfterValidator(_timezone)]
Subnet = Annotated[str, AfterValidator(lambda value: str(ip_network(value)))]
Vlan = Annotated[int, Field(ge=1, le=4094)]
Criticality = Annotated[int, Field(ge=0, le=100)]
Interval = Annotated[int, Field(ge=5, le=10080)]
SiteStatus = Literal["active", "inactive"]
TrustLevel = Literal["trusted", "restricted", "untrusted"]
Lifecycle = Literal["planned", "in_use", "spare", "retired"]


class OrganizationOut(Out):
    id: UUID
    code: str
    name: str
    description: str | None
    status: str


class OrganizationUpdate(In):
    name: Name = ""
    description: Description | None = None


class SiteDetail(Out):
    id: UUID
    code: str
    name: str
    site_type: str | None
    address: str | None
    timezone: str | None
    status: str


class SiteCreate(In):
    code: Code
    name: Name
    site_type: Literal["headquarters", "restaurant", "warehouse", "other"] = "restaurant"
    address: Description | None = None
    timezone: Timezone = "Asia/Riyadh"


class SiteUpdate(In):
    name: Name = ""
    site_type: Literal["headquarters", "restaurant", "warehouse", "other"] = "restaurant"
    address: Description | None = None
    timezone: Timezone = "Asia/Riyadh"
    status: SiteStatus = "active"


class ZoneOut(Out):
    id: UUID
    site_id: UUID
    name: str
    vlan_id: int | None
    subnet: str | None
    gateway: str | None
    zone_type: str | None
    purpose: str | None
    trust_level: str | None
    status: str | None


class ZoneCreate(In):
    site_id: UUID
    name: Text100
    zone_type: ZoneType
    vlan_id: Vlan | None = None
    subnet: Subnet | None = None
    gateway: Ip | None = None
    purpose: Description | None = None
    trust_level: TrustLevel | None = None


class ZoneUpdate(In):
    name: Text100 = ""
    zone_type: ZoneType = "corporate"
    vlan_id: Vlan | None = None
    subnet: Subnet | None = None
    gateway: Ip | None = None
    purpose: Description | None = None
    trust_level: TrustLevel | None = None
    status: Literal["active", "retired"] = "active"


class AssetFields(In):
    zone_id: UUID | None = None
    owner_id: UUID | None = None
    asset_tag: Text100 | None = None
    hostname: Text255 | None = None
    vendor: Text100 | None = None
    model: Name | None = None
    serial_number: Name | None = None
    primary_ip: Ip | None = None
    primary_mac: Mac | None = None
    operating_system: Text100 | None = None
    os_version: Text100 | None = None
    firmware_version: Text100 | None = None
    physical_location: Name | None = None
    criticality: Criticality | None = None
    lifecycle_status: Lifecycle | None = None
    management_status: ManagementStatus = "unknown"


class AssetCreate(AssetFields):
    site_id: UUID
    display_name: Name
    asset_type: AssetType


class AssetUpdate(AssetFields):
    display_name: Name = ""
    asset_type: AssetType = "unknown_device"


class AssetOut(Out):
    id: UUID
    site_id: UUID
    zone_id: UUID | None
    owner_id: UUID | None
    asset_tag: str | None
    display_name: str
    hostname: str | None
    asset_type: str
    vendor: str | None
    model: str | None
    serial_number: str | None
    primary_ip: str | None
    primary_mac: str | None
    operating_system: str | None
    os_version: str | None
    firmware_version: str | None
    physical_location: str | None
    criticality: int | None
    management_status: str | None
    lifecycle_status: str | None
    availability_status: str | None
    identity_confidence: str | None
    first_seen_at: datetime | None
    last_seen_at: datetime | None
    zone_name: str | None = None
    freshness: Freshness = "unknown"


class SourceOut(Out):
    integration_name: str
    integration_type: str
    external_id: str
    match_confidence: str | None
    observed_at: datetime | None
    last_synced_at: datetime | None


class AssetDetail(AssetOut):
    sources: list[SourceOut]


class InterfaceOut(Out):
    id: UUID
    asset_id: UUID
    zone_id: UUID | None
    interface_name: str | None
    interface_type: str | None
    mac_address: str | None
    ip_address: str | None
    link_status: str | None
    speed_mbps: int | None
    last_observed_at: datetime | None


class SoftwareOut(Out):
    id: UUID
    asset_id: UUID
    evidence_id: UUID
    product_name: str
    vendor: str | None
    version: str | None
    support_status: str | None
    last_observed_at: datetime | None


class ComplianceOut(Out):
    id: UUID
    asset_id: UUID
    evidence_id: UUID
    enrollment_status: str | None
    compliance_status: str
    protection_status: str | None
    firewall_status: str | None
    encryption_status: str | None
    update_status: str | None
    observed_at: datetime | None
    asset_name: str = ""
    site_id: UUID | None = None
    source_name: str = ""
    freshness: Freshness = "unknown"


class SnapshotOut(Out):
    id: UUID
    asset_id: UUID
    evidence_id: UUID
    snapshot_version: int | None
    configuration_type: str | None
    configuration_hash: str | None
    sanitized_configuration: dict[str, Any] | None
    review_status: str | None
    captured_at: datetime | None


class EventOut(Out):
    id: UUID
    site_id: UUID
    asset_id: UUID | None
    evidence_id: UUID
    event_type: str | None
    category: str | None
    title: str | None
    severity: str | None
    status: str | None
    observed_at: datetime | None


class RelationshipOut(Out):
    id: UUID
    site_id: UUID
    source_asset_id: UUID
    destination_asset_id: UUID
    relationship_type: str | None
    confidence: str | None
    verification_status: str
    evidence_id: UUID
    last_seen_at: datetime | None


class RelationshipReview(In):
    verification_status: Literal["verified", "rejected"]


class TopologyNode(Out):
    id: UUID
    display_name: str
    asset_type: str
    primary_ip: str | None
    availability_status: str | None
    zone_name: str | None
    freshness: Freshness


class TopologyEdge(RelationshipOut):
    source_port: str | None
    destination_port: str | None
    freshness: Freshness


class TopologyOut(Out):
    nodes: list[TopologyNode]
    edges: list[TopologyEdge]
    total_assets: int
    # Connections that lead to a device the user may not see or that is beyond the limit.
    hidden_edges: int


class EvidenceOut(Out):
    id: UUID
    site_id: UUID
    integration_id: UUID | None
    asset_id: UUID | None
    submitted_by: UUID | None
    source_record_reference: str | None
    evidence_type: str | None
    content_hash: str
    classification: str | None
    observed_at: datetime | None
    collected_at: datetime
    retention_until: datetime | None


class EvidenceDetail(EvidenceOut):
    sanitized_payload: dict[str, Any] | None


class EvidenceSubmit(In):
    site_id: UUID
    asset_id: UUID | None = None
    evidence_type: Text50
    classification: Literal["internal", "confidential"] = "internal"
    observed_at: AwareDatetime
    payload: Annotated[dict[str, Any], Field(min_length=1)]


class IntegrationTypeOut(Out):
    type: str
    label: str
    provides: list[str]


class IntegrationOut(Out):
    id: UUID
    site_id: UUID
    name: str
    integration_type: str
    secret_reference: str | None
    configuration: dict[str, Any] | None
    sync_interval_minutes: int | None
    is_enabled: bool
    last_success_at: datetime | None
    next_sync_at: datetime | None
    health: Health = "pending"


SecretReference = Annotated[str, StringConstraints(pattern=r"^[a-z0-9_]{1,100}$")]


class IntegrationCreate(In):
    site_id: UUID
    name: Name
    integration_type: Text50
    secret_reference: SecretReference | None = None
    configuration: dict[str, Any] | None = None
    sync_interval_minutes: Interval = 60
    is_enabled: bool = False


class IntegrationUpdate(In):
    name: Name = ""
    secret_reference: SecretReference | None = None
    configuration: dict[str, Any] | None = None
    sync_interval_minutes: Interval = 60
    is_enabled: bool = False


class CheckOut(Out):
    message: str


class RunOut(Out):
    id: UUID
    integration_id: UUID
    integration_name: str = ""
    status: str
    records_received: int | None
    records_processed: int | None
    records_rejected: int | None
    error_code: str | None
    error_message: str | None
    started_at: datetime | None
    completed_at: datetime | None
