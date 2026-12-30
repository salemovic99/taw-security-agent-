"""The adapter interface and the common format that every source is translated to.

An adapter can only check its connection, read, and translate. There is no
method that could change the source system.
"""

from datetime import datetime
from decimal import Decimal
from ipaddress import ip_address
from typing import Annotated, Any, ClassVar, Literal

from pydantic import AfterValidator, AwareDatetime, BaseModel, ConfigDict, Field, StringConstraints

from app.domain.inventory import AssetType

MAX_RECORDS = 10_000


class AdapterError(Exception):
    """Expected failure. The message is stored and displayed, so it must not contain secrets."""

    def __init__(self, code: str, message: str, *, retryable: bool = False) -> None:
        super().__init__(message)
        self.code = code
        self.retryable = retryable


def _text(length: int) -> Any:
    return Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=length)]


Text20, Text30, Text50, Text100, Text150, Text255 = (_text(n) for n in (20, 30, 50, 100, 150, 255))
Ip = Annotated[str, AfterValidator(lambda value: str(ip_address(value)))]
Mac = Annotated[
    str,
    StringConstraints(pattern=r"^([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$"),
    AfterValidator(lambda value: value.replace("-", ":").lower()),
]
Severity = Literal["critical", "high", "medium", "low", "informational"]
Confidence = Literal["high", "medium", "low", "unknown"]


class Normalized(BaseModel):
    model_config = ConfigDict(extra="forbid")


class InterfaceData(Normalized):
    name: Text100
    type: Text30 | None = None
    mac: Mac | None = None
    ip: Ip | None = None
    link_status: Text20 | None = None
    speed_mbps: Annotated[int, Field(ge=0)] | None = None


class SoftwareData(Normalized):
    name: Text255
    vendor: Text150 | None = None
    version: Text100 | None = None
    type: Text30 | None = None


class ComplianceData(Normalized):
    enrollment_status: Text30 | None = None
    compliance_status: Literal["compliant", "noncompliant", "unknown", "stale", "not_applicable"] = "unknown"
    protection_status: Text30 | None = None
    firewall_status: Text30 | None = None
    encryption_status: Text30 | None = None
    update_status: Text30 | None = None


class AssetData(Normalized):
    name: Text150
    asset_type: AssetType = "unknown_device"
    hostname: Text255 | None = None
    vendor: Text100 | None = None
    model: Text150 | None = None
    serial_number: Text150 | None = None
    ip: Ip | None = None
    mac: Mac | None = None
    operating_system: Text100 | None = None
    os_version: Text100 | None = None
    firmware_version: Text100 | None = None
    availability_status: Text30 | None = None
    managed: bool | None = None
    interfaces: list[InterfaceData] = []
    software: list[SoftwareData] = []
    compliance: ComplianceData | None = None


class LinkData(Normalized):
    """A connection between two devices, named by their ids in the same source."""

    source_id: Text255
    destination_id: Text255
    type: Text50
    source_port: Text100 | None = None
    destination_port: Text100 | None = None
    # True when the source deduced the link instead of seeing it (for example with LLDP).
    inferred: bool
    confidence: Confidence


class EventData(Normalized):
    type: Text100
    category: Text100 | None = None
    title: Text255
    severity: Severity
    status: Text30 | None = None
    hostname: Text255 | None = None


class ConfigurationData(Normalized):
    type: Text50
    text: Annotated[str, Field(max_length=1_000_000)]


class AdvisoryData(Normalized):
    title: Text255
    description: Annotated[str, Field(max_length=10_000)] | None = None
    vendor: Text150 | None = None
    product: Text150 | None = None
    # Each range has "exact", or "from" (included) and "before" (excluded).
    affected_versions: Annotated[list[dict[Literal["exact", "from", "before"], Text50]], Field(max_length=100)] = []
    severity: Severity | None = None
    cvss_score: Annotated[Decimal, Field(ge=0, le=10, decimal_places=1)] | None = None
    reference_url: Annotated[str, StringConstraints(pattern=r"^https://", max_length=2000)] | None = None
    remediation: Annotated[str, Field(max_length=10_000)] | None = None
    updated_at: AwareDatetime | None = None


class Item(Normalized):
    """One source record, translated. It becomes one piece of evidence."""

    external_id: Annotated[str, StringConstraints(min_length=1, max_length=200)]
    evidence_type: Text50
    observed_at: AwareDatetime
    asset: AssetData | None = None
    links: list[LinkData] = []
    event: EventData | None = None
    configuration: ConfigurationData | None = None
    advisory: AdvisoryData | None = None


class Adapter:
    type: ClassVar[str]
    label: ClassVar[str]
    provides: ClassVar[tuple[str, ...]]
    # Fields that change on every read. They are left out of the stored evidence, so that
    # unchanged devices do not produce new evidence with every synchronization.
    volatile: ClassVar[frozenset[str]] = frozenset()

    def check(self) -> str:
        """Validate connection and permissions. Returns a short description or raises AdapterError."""
        raise NotImplementedError

    def fetch(self, now: datetime) -> list[dict[str, Any]]:
        """Read all records in the format of the source, or raise AdapterError."""
        raise NotImplementedError

    def normalize(self, raw: dict[str, Any]) -> Item:
        """Translate one record. Any exception rejects that record only."""
        raise NotImplementedError
