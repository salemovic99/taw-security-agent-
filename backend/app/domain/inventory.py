"""Inventory vocabulary and rules: device identity, zones, data freshness."""

from collections.abc import Iterable
from datetime import datetime, timedelta
from ipaddress import IPv4Network, IPv6Network, ip_address, ip_network
from typing import Literal

AssetType = Literal[
    "gateway",
    "firewall",
    "switch",
    "access_point",
    "desktop",
    "laptop",
    "server",
    "virtual_machine",
    "printer",
    "ip_phone",
    "pbx",
    "cctv_camera",
    "nvr",
    "nas",
    "iot_device",
    "ups",
    "unknown_device",
]
ZoneType = Literal["corporate", "wireless", "cctv", "voice", "guest", "server", "management"]
ManagementStatus = Literal["managed", "unmanaged", "unknown"]
Freshness = Literal["current", "stale", "unknown"]
Health = Literal["disabled", "pending", "healthy", "partial", "stale", "failing"]


def is_reliable_mac(mac: str | None) -> bool:
    """False for locally administered addresses: phones and laptops change these at random."""
    if not mac:
        return False
    first = int(mac.replace("-", ":").split(":")[0], 16)
    return not first & 0b11 and mac.replace("-", ":").lower() != "00:00:00:00:00:00"


def conflicting(first: str | None, second: str | None) -> bool:
    """Both known and different. An unknown value never conflicts."""
    return bool(first and second and first.casefold() != second.casefold())


def zone_for_address[K](address: str | None, zones: Iterable[tuple[K, str | None]]) -> K | None:
    """The zone with the most specific subnet that contains the address."""
    if not address:
        return None
    ip = ip_address(address)
    best: tuple[int, K] | None = None
    for key, subnet in zones:
        if subnet is None:
            continue
        network = ip_network(subnet)
        if ip in network and (best is None or network.prefixlen > best[0]):
            best = (network.prefixlen, key)
    return best[1] if best else None


def zone_problem(subnet: IPv4Network | IPv6Network | None, gateway: str | None) -> str | None:
    if gateway is None:
        return None
    if subnet is None:
        return "A gateway needs a subnet."
    return None if ip_address(gateway) in subnet else "The gateway must be inside the subnet."


def freshness(last_seen: datetime | None, now: datetime, stale_after: timedelta) -> Freshness:
    if last_seen is None:
        return "unknown"
    return "current" if now - last_seen <= stale_after else "stale"


def integration_health(
    *,
    is_enabled: bool,
    last_outcome: str | None,
    last_success: datetime | None,
    interval_minutes: int | None,
    now: datetime,
) -> Health:
    if not is_enabled:
        return "disabled"
    if last_outcome == "failed":
        return "failing"
    if last_success is None:
        return "pending"
    # One missed run is tolerated.
    if now - last_success > timedelta(minutes=2 * (interval_minutes or 60) + 5):
        return "stale"
    return "partial" if last_outcome == "partial" else "healthy"
