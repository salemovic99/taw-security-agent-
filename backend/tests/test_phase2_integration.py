"""Phase 2 against a real PostgreSQL database."""

import json
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import func, select

from app.integrations.base import Adapter, AdapterError, AssetData, Item
from app.models.identity import Site
from app.models.integrations import (
    ConfigurationSnapshot,
    Evidence,
    Integration,
    IntegrationRun,
    SecurityEvent,
)
from app.models.network import (
    Asset,
    AssetCompliance,
    AssetInterface,
    AssetRelationship,
    AssetSourceRecord,
    NetworkZone,
    SoftwareInventory,
)
from app.models.operations import AuditLog
from app.services import integrations as service

pytestmark = pytest.mark.integration
API = "/api/v1"
NOW = datetime.now(UTC).replace(microsecond=0)

INVENTORY = (
    Asset,
    AssetInterface,
    AssetRelationship,
    AssetSourceRecord,
    SoftwareInventory,
    AssetCompliance,
    ConfigurationSnapshot,
    SecurityEvent,
    Evidence,
)


def integration(db, kind: str) -> Integration:
    return db.scalars(select(Integration).where(Integration.integration_type == kind)).one()


def site(db, code: str) -> Site:
    return db.scalars(select(Site).where(Site.code == code)).one()


def sync(db, kind: str, now: datetime = NOW) -> IntegrationRun:
    run = service.run_sync(db, integration(db, kind).id, scheduled=False, now=now, sleep=lambda _: None)
    assert run is not None
    return run


def sync_all(db, now: datetime = NOW) -> None:
    for kind in db.scalars(select(Integration.integration_type).order_by(Integration.integration_type)).all():
        assert sync(db, kind, now).status == "succeeded", kind


def counts(db) -> dict[str, int]:
    return {m.__tablename__: db.scalar(select(func.count()).select_from(m)) for m in INVENTORY}


def asset(db, name: str) -> Asset:
    return db.scalars(select(Asset).where(Asset.display_name == name)).one()


class FakeAdapter(Adapter):
    """Returns the given records: (id, seconds ago, asset fields)."""

    type = "unifi"

    def __init__(self, *records):
        self.records = records

    def fetch(self, now):
        return [{"id": i, "at": (now - timedelta(seconds=ago)).isoformat(), "asset": a} for i, ago, a in self.records]

    def normalize(self, raw):
        return Item(
            external_id=raw["id"],
            evidence_type="fake",
            observed_at=datetime.fromisoformat(raw["at"]),
            asset=AssetData(**raw["asset"]),
        )


@pytest.fixture
def fake(monkeypatch):
    def use(*records):
        monkeypatch.setattr("app.services.integrations.get_adapter", lambda _: FakeAdapter(*records))

    return use


# --- Synchronization ---------------------------------------------------------


def test_repeating_a_synchronization_changes_nothing(seeded):
    sync_all(seeded)
    first = counts(seeded)
    assert first["assets"] > 0
    assert first["asset_relationships"] > 0
    sync_all(seeded)
    sync_all(seeded)
    assert counts(seeded) == first


def test_sources_are_merged_into_one_asset(seeded):
    sync_all(seeded)
    # UniFi and Zabbix report the switch; Intune and Defender report the laptop.
    for name in ("HQ Core Switch",):
        sources = select(func.count()).where(AssetSourceRecord.asset_id == asset(seeded, name).id)
        assert seeded.scalar(sources) == 2
    laptops = seeded.scalars(select(Asset).where(func.lower(Asset.hostname) == "hq-lt-001")).all()
    assert len(laptops) == 1
    assert laptops[0].asset_type == "laptop"


def test_assets_are_placed_in_zones(seeded):
    sync(seeded, "zabbix")
    zone = seeded.get(NetworkZone, asset(seeded, "HQ File Server").zone_id)
    assert zone.name == "Servers"


def test_configuration_secrets_never_reach_the_database(seeded):
    sync_all(seeded)
    snapshot = seeded.scalars(select(ConfigurationSnapshot)).one()
    assert "service telnet" in snapshot.sanitized_configuration["lines"]
    stored = [json.dumps(p) for p in seeded.scalars(select(Evidence.sanitized_payload))]
    stored.append(json.dumps(snapshot.sanitized_configuration))
    for text in stored:
        assert "FAKEFAKE" not in text
        assert "fake-community" not in text


def test_observed_and_inferred_links_are_distinguished(seeded):
    sync_all(seeded)
    found = set(
        seeded.execute(select(AssetRelationship.relationship_type, AssetRelationship.verification_status)).tuples()
    )
    assert found == {("uplink", "observed"), ("depends_on", "inferred")}


# --- Device identity ---------------------------------------------------------


def test_a_reused_ip_address_does_not_merge_devices(seeded, fake):
    fake(("a", 0, {"name": "First", "ip": "192.0.2.50", "serial_number": "S1"}))
    sync(seeded, "unifi", NOW - timedelta(days=1))
    fake(("b", 0, {"name": "Second", "ip": "192.0.2.50"}))
    sync(seeded, "unifi")
    assert asset(seeded, "First").id != asset(seeded, "Second").id


def test_same_name_but_different_serial_stays_separate(seeded, fake):
    fake(
        ("a", 0, {"name": "First", "hostname": "pc", "serial_number": "S1"}),
        ("b", 0, {"name": "Second", "hostname": "pc", "serial_number": "S2"}),
    )
    sync(seeded, "unifi")
    assert asset(seeded, "First").id != asset(seeded, "Second").id


def test_replaced_hardware_becomes_a_new_asset(seeded, fake):
    fake(("a", 0, {"name": "Old unit", "serial_number": "S1"}))
    sync(seeded, "unifi", NOW - timedelta(days=1))
    fake(("a", 0, {"name": "New unit", "serial_number": "S2"}))
    sync(seeded, "unifi")
    record = seeded.scalars(select(AssetSourceRecord)).one()
    assert record.asset_id == asset(seeded, "New unit").id
    assert asset(seeded, "Old unit").serial_number == "S1"


def test_older_observations_do_not_replace_newer_ones(seeded, fake):
    fake(("a", 0, {"name": "Device", "serial_number": "S1", "firmware_version": "2"}))
    sync(seeded, "unifi", NOW - timedelta(minutes=1))
    fake(("b", 3600, {"name": "Device", "serial_number": "S1", "firmware_version": "1", "model": "M"}))
    sync(seeded, "unifi")
    device = asset(seeded, "Device")
    assert device.firmware_version == "2"
    assert device.model == "M"  # a gap is filled


def test_a_silent_source_deletes_nothing(seeded, fake):
    fake(("a", 0, {"name": "Device", "serial_number": "S1"}))
    sync(seeded, "unifi")
    fake()
    assert sync(seeded, "unifi").status == "succeeded"
    assert asset(seeded, "Device")


# --- Failures ----------------------------------------------------------------


def test_invalid_records_are_skipped_and_counted(seeded, fake):
    fake(
        ("a", 0, {"name": "Good"}),
        ("b", 0, {"name": "Bad address", "ip": "not-an-ip"}),
        ("c", -3600, {"name": "From the future"}),
        ("a", 0, {"name": "Duplicate"}),
    )
    run = sync(seeded, "unifi")
    assert (run.status, run.records_processed, run.records_rejected) == ("partial", 1, 3)
    assert "not-an-ip" not in run.error_message


def test_retries_are_limited(seeded, monkeypatch):
    calls = []

    class Broken(Adapter):
        def fetch(self, now):
            calls.append(now)
            raise AdapterError("timeout", "The source did not answer.", retryable=True)

    monkeypatch.setattr("app.services.integrations.get_adapter", lambda _: Broken())
    run = sync(seeded, "unifi")
    assert (run.status, run.error_code, len(calls)) == ("failed", "timeout", 3)
    assert integration(seeded, "unifi").last_success_at is None


def test_unexpected_errors_are_not_exposed(seeded, monkeypatch):
    class Broken(Adapter):
        def fetch(self, now):
            raise RuntimeError("password=HUNTER2")

    monkeypatch.setattr("app.services.integrations.get_adapter", lambda _: Broken())
    run = sync(seeded, "unifi")
    assert run.status == "failed"
    assert "HUNTER2" not in run.error_message


def test_schedule(seeded):
    assert len(service.due_integrations(seeded, NOW)) == 8
    sync(seeded, "unifi")
    unifi = integration(seeded, "unifi").id
    assert unifi not in service.due_integrations(seeded, NOW)
    assert unifi in service.due_integrations(seeded, NOW + timedelta(minutes=15))
    # A late scheduled job does nothing; a manual one still runs.
    assert service.run_sync(seeded, unifi, scheduled=True, now=NOW) is None
    assert service.run_sync(seeded, unifi, scheduled=False, now=NOW) is not None


def test_interrupted_run_does_not_block_forever(seeded):
    unifi = integration(seeded, "unifi")
    seeded.add(IntegrationRun(integration_id=unifi.id, status="running", started_at=NOW))
    seeded.commit()
    assert service.run_sync(seeded, unifi.id, scheduled=False, now=NOW) is None
    later = NOW + timedelta(minutes=16)
    service.due_integrations(seeded, later)
    seeded.commit()
    assert service.run_sync(seeded, unifi.id, scheduled=False, now=later) is not None
    assert "abandoned" in seeded.scalars(select(IntegrationRun.error_code)).all()


# --- API: scope and permissions ----------------------------------------------


@pytest.fixture
def branch_asset(seeded):
    record = Asset(site_id=site(seeded, "BR01").id, display_name="Branch device", asset_type="switch")
    seeded.add(record)
    seeded.commit()
    return record


def test_lists_are_limited_to_permitted_sites(login, seeded, branch_asset):
    sync_all(seeded)
    analyst = login("security_analyst").get(f"{API}/assets", params={"limit": 100}).json()
    assert analyst["total"] > 0
    assert str(branch_asset.id) not in {a["id"] for a in analyst["items"]}
    everything = login("auditor").get(f"{API}/assets", params={"limit": 100}).json()
    assert everything["total"] == analyst["total"] + 1
    assert "Branch device" not in login("security_analyst").get(f"{API}/assets/export.csv").text


def test_other_site_is_refused(login, seeded, branch_asset):
    technician = login("it_technician")
    assert technician.get(f"{API}/assets/{branch_asset.id}").status_code == 403
    assert technician.patch(f"{API}/assets/{branch_asset.id}", json={"criticality": 1}).status_code == 403
    branch = str(site(seeded, "BR01").id)
    assert technician.get(f"{API}/topology", params={"site_id": branch}).status_code == 403
    body = {"site_id": branch, "name": "x", "zone_type": "guest"}
    assert technician.post(f"{API}/network-zones", json=body).status_code == 403


@pytest.mark.parametrize(
    "path",
    [
        "assets",
        "assets/export.csv",
        "asset-interfaces",
        "asset-relationships",
        "software-inventory",
        "endpoint-compliance",
        "network-zones",
        "network-zones/export.csv",
        "configuration-snapshots",
        "security-events",
        "evidence",
        "integrations",
        "integration-runs",
        "integration-types",
        "sites",
        "organizations",
    ],
)
def test_every_list_needs_a_role(login, seeded, path):
    sync_all(seeded)
    assert login("no_access").get(f"{API}/{path}").status_code == 403
    assert login("auditor").get(f"{API}/{path}").status_code == 200


def test_auditor_changes_nothing(login, seeded):
    sync(seeded, "unifi")
    client = login("auditor")
    hq = str(site(seeded, "HQ").id)
    zone = {"site_id": hq, "name": "x", "zone_type": "guest"}
    assert client.post(f"{API}/network-zones", json=zone).status_code == 403
    assert client.post(f"{API}/sites", json={"code": "X1", "name": "x"}).status_code == 403
    kind = integration(seeded, "unifi").id
    assert client.patch(f"{API}/integrations/{kind}", json={"is_enabled": False}).status_code == 403
    assert client.post(f"{API}/integrations/{kind}/sync").status_code == 403
    link = seeded.scalars(select(AssetRelationship.id).limit(1)).one()
    body = {"verification_status": "rejected"}
    assert client.patch(f"{API}/asset-relationships/{link}", json=body).status_code == 403


# --- API: inventory ----------------------------------------------------------


def test_search_filter_and_sort(login, seeded):
    sync_all(seeded)
    client = login("auditor")

    def names(**params):
        response = client.get(f"{API}/assets", params=params)
        assert response.status_code == 200, response.text
        return [a["display_name"] for a in response.json()["items"]]

    assert names(q="core") == ["HQ Core Switch"]
    assert names(q="192.0.2.130") == ["HQ File Server"]
    assert names(q="00-00-5E-00-53-14") == ["HQ File Server"]
    assert names(q="%") == []  # not a wildcard
    assert names(asset_type="gateway") == ["HQ Gateway"]
    assert names(freshness="stale", asset_type="printer") == ["HQ Old Printer"]
    ordered = names(sort="display_name", order="desc", limit=100)
    assert ordered == list(reversed(names(sort="display_name", limit=100)))


def test_zone_rules(login, seeded):
    client = login("it_technician")
    base = {"site_id": str(site(seeded, "HQ").id), "name": "Demo", "zone_type": "guest"}

    def code(**extra):
        response = client.post(f"{API}/network-zones", json=base | extra)
        return response.status_code, response.json().get("error", {}).get("code")

    assert code(vlan_id=10) == (409, "vlan_in_use")
    assert code(vlan_id=5000)[0] == 422
    assert code(subnet="198.51.100.1/24")[0] == 422  # host bits set
    assert code(subnet="198.51.100.0/24", gateway="192.0.2.1") == (422, "invalid_zone")
    assert code(vlan_id=80, subnet="198.51.100.0/24", gateway="198.51.100.1")[0] == 201


def test_details_from_a_source_cannot_be_overwritten_by_hand(login, seeded):
    sync(seeded, "zabbix")
    client, device = login("it_technician"), asset(seeded, "HQ File Server")
    url = f"{API}/assets/{device.id}"
    assert client.patch(url, json={"serial_number": "x"}).json()["error"]["code"] == "maintained_by_source"
    assert client.patch(url, json={"display_name": None}).status_code == 422
    assert client.patch(url, json={"criticality": 90, "display_name": "Files"}).status_code == 200
    sync(seeded, "zabbix")
    seeded.refresh(device)
    assert (device.criticality, device.display_name) == (90, "Files")


def test_topology_and_review(login, seeded):
    sync_all(seeded)
    client, params = login("it_technician"), {"site_id": str(site(seeded, "HQ").id)}
    topology = client.get(f"{API}/topology", params=params).json()
    assert topology["total_assets"] == len(topology["nodes"])
    assert topology["hidden_edges"] == 0
    guess = next(e for e in topology["edges"] if e["verification_status"] == "inferred")
    response = client.patch(
        f"{API}/asset-relationships/{guess['id']}", json={"verification_status": "rejected"}
    )
    assert response.status_code == 200
    sync_all(seeded)  # the decision survives
    edges = client.get(f"{API}/topology", params=params).json()["edges"]
    assert guess["id"] not in {e["id"] for e in edges}


def test_submitted_evidence_is_sanitized(login, seeded):
    body = {
        "site_id": str(site(seeded, "HQ").id),
        "evidence_type": "inspection",
        "observed_at": NOW.isoformat(),
        "payload": {"result": "ok", "admin_password": "HUNTER2"},
    }
    response = login("it_technician").post(f"{API}/evidence", json=body)
    assert response.status_code == 201, response.text
    assert response.json()["sanitized_payload"] == {"result": "ok", "admin_password": "[redacted]"}
    assert response.json()["submitted_by"]
    assert login("management_viewer").post(f"{API}/evidence", json=body).status_code == 403


def test_sites(login, seeded):
    admin = login("administrator")
    created = admin.post(f"{API}/sites", json={"code": "BR02", "name": "Branch 02"})
    assert created.status_code == 201, created.text
    assert admin.post(f"{API}/sites", json={"code": "BR02", "name": "Again"}).status_code == 409
    url = f"{API}/sites/{created.json()['id']}"
    assert admin.patch(url, json={"status": "inactive"}).json()["status"] == "inactive"
    assert admin.patch(url, json={"timezone": "Mars/Base"}).status_code == 422


# --- API: integrations -------------------------------------------------------


def test_integration_settings(login, seeded):
    admin = login("administrator")
    base = {"site_id": str(site(seeded, "HQ").id), "name": "Demo", "integration_type": "unifi"}
    created = admin.post(f"{API}/integrations", json=base)
    assert created.json()["is_enabled"] is False
    assert created.json()["health"] == "disabled"
    leaked = admin.post(f"{API}/integrations", json=base | {"configuration": {"password": "HUNTER2"}})
    assert leaked.json()["error"]["code"] == "secret_in_configuration"
    unknown = admin.post(f"{API}/integrations", json=base | {"integration_type": "nmap"})
    assert unknown.json()["error"]["code"] == "unknown_type"


def test_manual_synchronization(login, seeded, queued):
    admin, record = login("administrator"), integration(seeded, "unifi")
    url = f"{API}/integrations/{record.id}"
    assert admin.post(f"{url}/check").status_code == 200
    assert admin.post(f"{url}/sync").status_code == 202
    assert queued == [record.id]
    admin.patch(url, json={"is_enabled": False})
    assert admin.post(f"{url}/sync").status_code == 409
    actions = set(seeded.scalars(select(AuditLog.action)))
    assert {"integration.sync_requested", "integration.updated"} <= actions
