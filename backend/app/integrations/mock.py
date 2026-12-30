"""Mock adapters with synthetic data.

Field names imitate the real products from memory. Compare them with the
vendor's documentation before writing a live adapter. All addresses come from
ranges reserved for documentation (RFC 5737, RFC 7042).
"""

from datetime import UTC, datetime, timedelta
from typing import Any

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

_SEVERITY = {0: "informational", 1: "informational", 2: "low", 3: "medium", 4: "high", 5: "critical"}


def _mac(number: int) -> str:
    return f"00:00:5e:00:53:{number:02x}"


def _iso(value: datetime) -> str:
    return value.isoformat()


def _time(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


class MockAdapter(Adapter):
    def check(self) -> str:
        return "Mock data: no system was contacted."


class UniFiMock(MockAdapter):
    type = "unifi"
    label = "UniFi Network"
    provides = ("assets", "interfaces", "topology")
    volatile = frozenset({"last_seen"})

    _TYPES = {"ugw": "gateway", "usw": "switch", "uap": "access_point"}

    def fetch(self, now: datetime) -> list[dict[str, Any]]:
        seen = int((now - timedelta(minutes=2)).timestamp())

        def device(number: int, kind: str, name: str, model: str, version: str, **extra: Any) -> dict[str, Any]:
            return {
                "mac": _mac(number),
                "type": kind,
                "name": name,
                "model": model,
                "version": version,
                "serial": f"DEMO-NET-{number:03d}",
                "ip": f"192.0.2.{number}",
                "state": 1,
                "last_seen": seen,
            } | extra

        def ports(count: int) -> list[dict[str, Any]]:
            return [{"name": f"Port {n}", "up": n < count, "speed": 1000} for n in range(1, count + 1)]

        def uplink(mac: int, own: str, remote: str) -> dict[str, Any]:
            return {"uplink": {"uplink_mac": _mac(mac), "port": own, "remote_port": remote, "via": "lldp"}}

        to_gateway = uplink(1, "Port 1", "Port 1")
        to_core = uplink(2, "Port 1", "Port 2")
        to_access = uplink(3, "Port 1", "Port 2")
        return [
            device(1, "ugw", "HQ Gateway", "Demo Gateway", "4.0.1", port_table=ports(3)),
            device(2, "usw", "HQ Core Switch", "Demo Switch 24", "7.0.2", port_table=ports(5), **to_gateway),
            device(3, "usw", "HQ Access Switch", "Demo Switch 16", "6.2.0", port_table=ports(4), **to_core),
            device(4, "uap", "HQ Office AP", "Demo AP", "6.6.5", port_table=ports(1), **to_access),
        ]

    def normalize(self, raw: dict[str, Any]) -> Item:
        up = raw.get("uplink")
        return Item(
            external_id=raw["mac"],
            evidence_type="network_device",
            observed_at=datetime.fromtimestamp(raw["last_seen"], UTC),
            asset=AssetData(
                name=raw["name"],
                asset_type=self._TYPES.get(raw["type"], "unknown_device"),
                vendor="Ubiquiti",
                model=raw.get("model"),
                serial_number=raw.get("serial"),
                ip=raw.get("ip"),
                mac=raw["mac"],
                firmware_version=raw.get("version"),
                availability_status="online" if raw.get("state") == 1 else "offline",
                managed=True,
                interfaces=[
                    InterfaceData(
                        name=port["name"],
                        type="ethernet",
                        link_status="up" if port.get("up") else "down",
                        speed_mbps=port.get("speed"),
                    )
                    for port in raw.get("port_table", [])
                ],
            ),
            links=[
                LinkData(
                    source_id=up["uplink_mac"],
                    destination_id=raw["mac"],
                    type="uplink",
                    source_port=up.get("remote_port"),
                    destination_port=up.get("port"),
                    inferred=up.get("via") != "lldp",
                    confidence="high" if up.get("via") == "lldp" else "low",
                )
            ]
            if up
            else [],
        )


class ZabbixMock(MockAdapter):
    type = "zabbix"
    label = "Zabbix"
    provides = ("assets", "topology")
    volatile = frozenset({"lastaccess"})

    def fetch(self, now: datetime) -> list[dict[str, Any]]:
        def host(number: int, name: str, kind: str, os: str, mac: int, ip: int, minutes: int = 1) -> dict[str, Any]:
            return {
                "hostid": str(10000 + number),
                "host": name.lower().replace(" ", "-"),
                "name": name,
                "available": "1" if minutes < 60 else "2",
                "lastaccess": int((now - timedelta(minutes=minutes)).timestamp()),
                "inventory": {
                    "type": kind,
                    "os": os,
                    "macaddress_a": _mac(mac),
                    "serialno_a": f"DEMO-{'NET' if mac < 10 else 'HOST'}-{mac:03d}",
                },
                "interfaces": [{"ip": f"192.0.2.{ip}"}],
                "depends_on": "10001" if number != 1 else None,
            }

        return [
            host(1, "HQ Core Switch", "switch", "", 2, 2),  # also reported by UniFi
            host(2, "HQ File Server", "server", "Demo Linux 12", 20, 130),
            host(3, "HQ Camera Recorder", "nvr", "", 21, 98),
            host(4, "HQ Phone System", "pbx", "", 22, 66),
            host(5, "HQ Old Printer", "printer", "", 23, 40, minutes=60 * 24 * 10),  # stale
        ]

    def normalize(self, raw: dict[str, Any]) -> Item:
        inventory = raw.get("inventory") or {}
        parent = raw.get("depends_on")
        return Item(
            external_id=raw["hostid"],
            evidence_type="monitored_host",
            observed_at=datetime.fromtimestamp(raw["lastaccess"], UTC),
            asset=AssetData(
                name=raw["name"],
                hostname=raw["host"],
                asset_type=inventory.get("type") or "unknown_device",
                operating_system=inventory.get("os") or None,
                serial_number=inventory.get("serialno_a") or None,
                mac=inventory.get("macaddress_a") or None,
                ip=next((i["ip"] for i in raw.get("interfaces", []) if i.get("ip")), None),
                availability_status={"1": "online", "2": "offline"}.get(raw.get("available", ""), "unknown"),
            ),
            # A monitoring dependency suggests a connection but does not prove one.
            links=[
                LinkData(
                    source_id=parent,
                    destination_id=raw["hostid"],
                    type="depends_on",
                    inferred=True,
                    confidence="low",
                )
            ]
            if parent
            else [],
        )


class IntuneMock(MockAdapter):
    type = "intune"
    label = "Microsoft Intune"
    provides = ("assets", "compliance")
    volatile = frozenset({"lastSyncDateTime"})

    def fetch(self, now: datetime) -> list[dict[str, Any]]:
        def device(number: int, state: str, encrypted: bool, hours: int) -> dict[str, Any]:
            return {
                "id": f"demo-intune-{number}",
                "deviceName": f"HQ-LT-{number:03d}",
                "serialNumber": f"DEMO-LT-{number:03d}",
                "manufacturer": "Demo Vendor",
                "model": "Demo Laptop 14",
                "operatingSystem": "Windows",
                "osVersion": "10.0.26100.1",
                "wiFiMacAddress": _mac(0x30 + number),
                "complianceState": state,
                "isEncrypted": encrypted,
                "lastSyncDateTime": _iso(now - timedelta(hours=hours)),
            }

        return [
            device(1, "compliant", True, 1),
            device(2, "noncompliant", False, 3),
            device(3, "inGracePeriod", True, 24 * 9),
        ]

    def normalize(self, raw: dict[str, Any]) -> Item:
        state = raw.get("complianceState")
        return Item(
            external_id=raw["id"],
            evidence_type="managed_device",
            observed_at=_time(raw["lastSyncDateTime"]),
            asset=AssetData(
                name=raw["deviceName"],
                hostname=raw["deviceName"],
                asset_type="laptop",
                vendor=raw.get("manufacturer"),
                model=raw.get("model"),
                serial_number=raw.get("serialNumber") or None,
                mac=raw.get("wiFiMacAddress") or None,
                operating_system=raw.get("operatingSystem"),
                os_version=raw.get("osVersion"),
                managed=True,
                compliance=ComplianceData(
                    enrollment_status="enrolled",
                    # Anything other than a clear answer is reported as unknown.
                    compliance_status=state if state in ("compliant", "noncompliant") else "unknown",
                    encryption_status="enabled" if raw.get("isEncrypted") else "disabled",
                ),
            ),
        )


class DefenderMock(MockAdapter):
    type = "defender"
    label = "Microsoft Defender"
    provides = ("assets", "compliance", "software")
    volatile = frozenset({"lastSeen"})

    def fetch(self, now: datetime) -> list[dict[str, Any]]:
        def machine(number: int, health: str, browser: str) -> dict[str, Any]:
            return {
                "id": f"demo-defender-{number}",
                "computerDnsName": f"hq-lt-{number:03d}",
                "osPlatform": "Windows",
                "healthStatus": health,
                "defenderAvStatus": "Updated" if health == "Active" else "Unknown",
                "lastSeen": _iso(now - timedelta(minutes=20)),
                "software": [{"name": "Demo Browser", "vendor": "Demo Vendor", "version": browser}],
            }

        return [machine(1, "Active", "141.0"), machine(2, "Inactive", "120.0")]

    def normalize(self, raw: dict[str, Any]) -> Item:
        return Item(
            external_id=raw["id"],
            evidence_type="protected_device",
            observed_at=_time(raw["lastSeen"]),
            asset=AssetData(
                name=raw["computerDnsName"],
                hostname=raw["computerDnsName"],
                operating_system=raw.get("osPlatform"),
                compliance=ComplianceData(
                    protection_status="active" if raw.get("healthStatus") == "Active" else "inactive",
                    update_status=str(raw.get("defenderAvStatus", "unknown")).lower(),
                ),
                software=[
                    SoftwareData(name=s["name"], vendor=s.get("vendor"), version=s.get("version"), type="application")
                    for s in raw.get("software", [])
                ],
            ),
        )


class EventMock(MockAdapter):
    """Shared by sources that deliver summaries of security events."""

    provides = ("events",)

    def normalize(self, raw: dict[str, Any]) -> Item:
        return Item(
            external_id=raw["id"],
            evidence_type="event_summary",
            observed_at=_time(raw["time"]),
            event=EventData(
                type=raw["type"],
                category=raw.get("category"),
                title=raw["title"],
                severity=_SEVERITY[raw["level"]],
                status="new",
                hostname=raw.get("host"),
            ),
        )


class SyslogMock(EventMock):
    type = "syslog"
    label = "Syslog event summaries"

    def fetch(self, now: datetime) -> list[dict[str, Any]]:
        # One summary per day: the same id describes the same period.
        day = now.astimezone(UTC).replace(hour=0, minute=0, second=0, microsecond=0)
        return [
            {
                "id": f"logins-{day:%Y%m%d}",
                "time": _iso(day),
                "type": "failed_login_summary",
                "category": "authentication",
                "title": "12 failed sign-ins on HQ File Server",
                "level": 3,
                "host": "hq-file-server",
            }
        ]


class N8nMock(EventMock):
    type = "n8n"
    label = "n8n workflow results"

    def fetch(self, now: datetime) -> list[dict[str, Any]]:
        day = now.astimezone(UTC).replace(hour=0, minute=0, second=0, microsecond=0)
        return [
            {
                "id": f"certificates-{day:%Y%m%d}",
                "time": _iso(day),
                "type": "certificate_check",
                "category": "maintenance",
                "title": "One internal certificate expires within 30 days",
                "level": 2,
            }
        ]


class ConfigurationMock(MockAdapter):
    type = "configuration_export"
    label = "Authorized configuration exports"
    provides = ("configurations",)
    volatile = frozenset({"exported_at"})

    def fetch(self, now: datetime) -> list[dict[str, Any]]:
        # Contains fake secrets on purpose: they must never reach the database.
        return [
            {
                "device": "HQ Access Switch",
                "serial": "DEMO-NET-003",
                "exported_at": _iso(now - timedelta(hours=1)),
                "text": "\n".join(
                    [
                        "hostname hq-access-switch",
                        "enable secret 5 $1$demo$FAKEFAKEFAKE",
                        "snmp-server community fake-community ro",
                        "vlan 20",
                        " name corporate",
                        "service telnet",
                    ]
                ),
            }
        ]

    def normalize(self, raw: dict[str, Any]) -> Item:
        return Item(
            external_id=raw["serial"],
            evidence_type="configuration",
            observed_at=_time(raw["exported_at"]),
            asset=AssetData(name=raw["device"], serial_number=raw["serial"], asset_type="switch"),
            configuration=ConfigurationData(type="running", text=raw["text"]),
        )


class AdvisoryMock(MockAdapter):
    type = "vendor_advisories"
    label = "Vendor vulnerability advisories"
    provides = ("advisories",)

    def fetch(self, now: datetime) -> list[dict[str, Any]]:
        return [
            {
                "id": "DEMO-2026-0001",
                "published": "2026-01-15T00:00:00Z",
                "title": "Synthetic advisory for Demo Browser before 130.0",
                "vendor": "Demo Vendor",
                "product": "Demo Browser",
                "affected": [{"before": "130.0"}],
                "severity": "high",
                "cvss": "8.1",
                "url": "https://advisories.example/DEMO-2026-0001",
                "fix": "Install Demo Browser 130.0 or newer.",
            },
            {
                "id": "DEMO-2026-0002",
                "published": "2026-02-10T00:00:00Z",
                "title": "Synthetic advisory for Demo Switch 16 firmware before 6.5",
                "vendor": "Ubiquiti",
                "product": "Demo Switch 16",
                "affected": [{"from": "6.0", "before": "6.5"}],
                "severity": "medium",
                "cvss": "5.3",
                "url": "https://advisories.example/DEMO-2026-0002",
                "fix": "Install firmware 6.5 or newer.",
            },
        ]

    def normalize(self, raw: dict[str, Any]) -> Item:
        published = _time(raw["published"])
        return Item(
            external_id=raw["id"],
            evidence_type="advisory",
            observed_at=published,
            advisory=AdvisoryData(
                title=raw["title"],
                vendor=raw.get("vendor"),
                product=raw.get("product"),
                affected_versions=raw.get("affected", []),
                severity=raw.get("severity"),
                cvss_score=raw.get("cvss"),
                reference_url=raw.get("url"),
                remediation=raw.get("fix"),
                updated_at=published,
            ),
        )
