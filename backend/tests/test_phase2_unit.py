"""Phase 2 rules that need no database."""

import json
from datetime import UTC, datetime, timedelta

import pytest

from app.api.listing import csv_response
from app.core.config import get_settings
from app.domain.inventory import freshness, integration_health, is_reliable_mac, zone_for_address
from app.domain.sanitize import content_hash, sanitize, sanitize_configuration
from app.integrations.base import Adapter, AdapterError
from app.integrations.registry import ADAPTERS, get_adapter

NOW = datetime(2026, 6, 1, 12, tzinfo=UTC)


@pytest.mark.parametrize(
    "line",
    [
        "enable secret 5 $1$abc$HUNTER2",
        "enable password 7 HUNTER2",
        "snmp-server community HUNTER2 ro",
        "username admin privilege 15 secret HUNTER2",
        "tacacs-server key HUNTER2",
        " wpa-psk ascii 0 HUNTER2",
        "url https://admin:HUNTER2@device.example/",
        "Authorization: Bearer HUNTER2HUNTER2",
        "-----BEGIN RSA PRIVATE KEY-----\nHUNTER2\n-----END RSA PRIVATE KEY-----",
        "-----BEGIN PRIVATE KEY-----\nHUNTER2",
    ],
)
def test_configuration_secrets_are_removed(line):
    cleaned = sanitize_configuration(f"hostname demo\n{line}\nservice telnet")
    assert "HUNTER2" not in "\n".join(cleaned)
    assert cleaned[0] == "hostname demo"


def test_nested_secrets_are_removed():
    source = {"wifi": [{"x_passphrase": "HUNTER2", "ssid": "Demo"}], "note": "api_key=HUNTER2", "port": 1}
    cleaned = sanitize(source)
    assert "HUNTER2" not in json.dumps(cleaned)
    assert cleaned["wifi"][0]["ssid"] == "Demo"
    assert cleaned["port"] == 1


def test_ordinary_text_is_kept():
    text = "Password policy changed on HQ File Server"
    assert sanitize(text) == text


def test_content_hash_ignores_key_order():
    assert content_hash({"a": 1, "b": 2}) == content_hash({"b": 2, "a": 1})


def test_random_mac_addresses_do_not_identify_devices():
    assert is_reliable_mac("00:00:5e:00:53:01")
    assert not is_reliable_mac("02:00:5e:00:53:01")  # locally administered
    assert not is_reliable_mac("00:00:00:00:00:00")
    assert not is_reliable_mac(None)


def test_most_specific_zone_wins():
    zones = [("wide", "192.0.2.0/24"), ("narrow", "192.0.2.32/27"), ("none", None), ("v6", "2001:db8::/32")]
    assert zone_for_address("192.0.2.40", zones) == "narrow"
    assert zone_for_address("192.0.2.1", zones) == "wide"
    assert zone_for_address("198.51.100.1", zones) is None


def test_freshness():
    limit = timedelta(hours=72)
    assert freshness(None, NOW, limit) == "unknown"
    assert freshness(NOW - timedelta(hours=72), NOW, limit) == "current"
    assert freshness(NOW - timedelta(hours=73), NOW, limit) == "stale"


@pytest.mark.parametrize(
    ("enabled", "outcome", "minutes", "expected"),
    [
        (False, "succeeded", 1, "disabled"),
        (True, None, None, "pending"),
        (True, "failed", 1, "failing"),
        (True, "succeeded", 10, "healthy"),
        (True, "partial", 10, "partial"),
        (True, "succeeded", 500, "stale"),
    ],
)
def test_integration_health(enabled, outcome, minutes, expected):
    success = NOW - timedelta(minutes=minutes) if minutes else None
    health = integration_health(
        is_enabled=enabled, last_outcome=outcome, last_success=success, interval_minutes=60, now=NOW
    )
    assert health == expected


@pytest.mark.parametrize("name", sorted(ADAPTERS))
def test_every_adapter_translates_its_mock_data(name):
    adapter = get_adapter(name)
    assert adapter.check()
    records = adapter.fetch(NOW)
    items = [adapter.normalize(record) for record in records]
    assert items
    assert len({item.external_id for item in items}) == len(items)
    json.dumps(records)  # evidence is stored as JSON


def test_all_required_adapters_exist_and_are_read_only():
    assert set(ADAPTERS) == {
        "unifi",
        "zabbix",
        "intune",
        "defender",
        "syslog",
        "vendor_advisories",
        "configuration_export",
        "n8n",
    }
    public = {name for name in vars(Adapter) if not name.startswith("_") and callable(getattr(Adapter, name))}
    assert public == {"check", "fetch", "normalize"}


def test_production_refuses_mock_data(monkeypatch):
    production = get_settings().model_copy(update={"app_env": "production"})
    monkeypatch.setattr("app.integrations.registry.get_settings", lambda: production)
    with pytest.raises(AdapterError):
        get_adapter("unifi")


def test_csv_cells_cannot_be_formulas():
    body = csv_response("x.csv", ["Name"], [["=1+1"], ["@SUM(A1)"], ["ok"], [None]]).body.decode()
    assert "'=1+1" in body
    assert "'@SUM(A1)" in body
    assert "\r\nok\r\n" in body
