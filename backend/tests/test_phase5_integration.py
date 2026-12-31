"""Phase 5 against a real PostgreSQL database."""

from datetime import UTC, datetime, timedelta
from uuid import UUID

import pytest
from kombu.exceptions import OperationalError
from sqlalchemy import func, select

from app.api.operations import get_report_queue
from app.models.findings import RiskException, SecurityFinding
from app.models.identity import Role, RoleAssignment, Site, User
from app.models.integrations import Integration
from app.models.network import Asset
from app.models.operations import AuditLog, Notification, Report
from app.models.remediation import RemediationTask
from app.services import identity, notifications, reports
from app.services.analysis import analyze_site
from app.services.integrations import run_sync

pytestmark = pytest.mark.integration
API = "/api/v1"
NOW = datetime.now(UTC).replace(microsecond=0) - timedelta(minutes=10)
ROLES = ("administrator", "security_analyst", "it_technician", "it_manager", "auditor", "management_viewer")


@pytest.fixture
def analyzed(seeded):
    for integration_id in seeded.scalars(select(Integration.id).order_by(Integration.integration_type)).all():
        run_sync(seeded, integration_id, scheduled=False, now=NOW, sleep=lambda _: None)
    analyze_site(seeded, site(seeded).id, NOW)
    seeded.commit()
    return seeded


def site(db, code="HQ") -> Site:
    return db.scalars(select(Site).where(Site.code == code)).one()


def person(db, code) -> User:
    return db.scalars(select(User).where(User.identity_subject == code)).one()


def a_finding(db) -> SecurityFinding:
    return db.scalars(select(SecurityFinding).order_by(SecurityFinding.title)).first()


def a_task(db, **values) -> RemediationTask:
    task = RemediationTask(
        finding_id=a_finding(db).id, task_code="T-TEST", title="Example task", status="open", **values
    )
    db.add(task)
    db.commit()
    return task


def an_exception(db, **values) -> RiskException:
    defaults = {"justification": "Example", "expires_at": datetime.now(UTC) + timedelta(days=5)}
    exception = RiskException(
        finding_id=a_finding(db).id, requested_by=person(db, "security_analyst").id, **defaults | values
    )
    db.add(exception)
    db.commit()
    return exception


def restrict(db, code, *permissions, site_code="HQ"):
    """Replaces the roles of a synthetic user with one custom role."""
    user = person(db, code)
    for assignment in db.scalars(select(RoleAssignment).where(RoleAssignment.user_id == user.id)):
        assignment.is_active = False
    role = db.scalar(select(Role).where(Role.code == f"custom_{code}")) or identity.create_role(
        db,
        person(db, "administrator"),
        code=f"custom_{code}",
        name="Custom",
        description=None,
        permissions=list(permissions),
    )
    db.add(RoleAssignment(user_id=user.id, role_id=role.id, site_id=site(db, site_code).id))
    db.commit()


# --- Dashboard ---------------------------------------------------------------


@pytest.mark.parametrize("role", ROLES)
def test_every_number_equals_the_list_behind_it(login, analyzed, role):
    a_task(analyzed, due_at=NOW - timedelta(days=1))
    an_exception(analyzed, status="approved")
    client = login(role)
    metrics = client.get(f"{API}/dashboard").json()["metrics"]
    assert metrics
    for metric in metrics:
        response = client.get(API + metric["resource"], params=metric["params"])
        assert response.status_code == 200, (metric, response.text)
        records = response.json()
        total = len(records) if isinstance(records, list) else records["total"]
        assert total == metric["value"], metric


def values(client, **params):
    metrics = client.get(f"{API}/dashboard", params=params).json()["metrics"]
    return {(metric["group"], metric["key"]): metric["value"] for metric in metrics}


def test_dashboard_numbers(login, analyzed):
    a_task(analyzed, due_at=NOW - timedelta(days=1))
    numbers = values(login("administrator"))
    assert numbers["findings", "open"] == 4
    assert numbers["findings_by_severity", "critical"] == 1
    assert numbers["findings_by_severity", "low"] == 0
    assert numbers["findings_by_site", str(site(analyzed).id)] == 4
    assert numbers["remediation", "overdue"] == 1
    assert numbers["integrations", "healthy"] == 8
    total = numbers["assets", "total"]
    assert total == sum(numbers["assets", key] for key in ("managed", "unmanaged", "unknown"))
    assert total == sum(numbers["assessment_coverage", key] for key in ("assessed", "not_assessed"))
    assert 0 < numbers["assessment_coverage", "assessed"] <= total
    assert sum(value for (group, _), value in numbers.items() if group == "vulnerability_trend") > 0


def test_retired_assets_are_not_counted(login, analyzed):
    client = login("administrator")
    before = values(client)["assets", "total"]
    analyzed.scalars(select(Asset)).first().lifecycle_status = "retired"
    analyzed.commit()
    assert values(client)["assets", "total"] == before - 1


def test_dashboard_respects_site_and_permissions(login, analyzed):
    client = login("administrator")
    assert values(client, site_id=str(site(analyzed, "BR01").id))["findings", "open"] == 0
    viewer = client = login("management_viewer")
    groups = {group for group, _ in values(viewer)}
    assert "findings" in groups
    assert not groups & {"assets", "integrations", "endpoint_compliance", "vulnerability_trend"}
    assert viewer.get(f"{API}/dashboard").json()["recent_events"] == []
    restrict(analyzed, "security_analyst", "findings:read", site_code="BR01")
    assert values(login("security_analyst"))["findings", "open"] == 0
    assert login("no_access").get(f"{API}/dashboard").json()["metrics"] == []


def test_assessed_filter_needs_the_evaluation_permission(login, analyzed):
    restrict(analyzed, "it_technician", "assets:read")
    client = login("it_technician")
    assert client.get(f"{API}/assets").json()["total"] > 0
    assert client.get(f"{API}/assets", params={"assessed": "true"}).json()["total"] == 0


# --- Search ------------------------------------------------------------------


def test_search_finds_only_what_the_user_may_see(login, analyzed):
    found = login("security_analyst").get(f"{API}/search", params={"q": "telnet"}).json()
    kinds = {group["kind"] for group in found}
    assert {"finding", "policy"} <= kinds
    assert all(len(group["hits"]) <= 5 and group["total"] >= len(group["hits"]) for group in found)
    viewer = login("management_viewer").get(f"{API}/search", params={"q": "telnet"}).json()
    assert {group["kind"] for group in viewer} == {"finding"}
    assert login("no_access").get(f"{API}/search", params={"q": "telnet"}).json() == []
    assert login("auditor").get(f"{API}/search", params={"q": "%%"}).json() == []


# --- Notifications -----------------------------------------------------------


def deliver(db, now=None):
    count = notifications.deliver(db, now or datetime.now(UTC))
    db.commit()
    return count


def received(db, code):
    return db.scalars(
        select(Notification.notification_type)
        .where(Notification.recipient_id == person(db, code).id)
        .order_by(Notification.notification_type)
    ).all()


def test_a_repeated_job_delivers_nothing_twice(analyzed):
    a_task(analyzed, assigned_to=person(analyzed, "it_technician").id, due_at=NOW - timedelta(days=1))
    assert deliver(analyzed) > 0
    before = analyzed.scalar(select(func.count()).select_from(Notification))
    assert deliver(analyzed) == 0
    assert deliver(analyzed, datetime.now(UTC) + timedelta(minutes=2)) == 0
    assert analyzed.scalar(select(func.count()).select_from(Notification)) == before


def test_notifications_reach_the_right_people(analyzed):
    a_task(analyzed, assigned_to=person(analyzed, "it_technician").id, due_at=NOW - timedelta(days=1))
    an_exception(analyzed)
    deliver(analyzed)
    # One of the four findings has the severity medium, which is below the default.
    assert received(analyzed, "security_analyst") == ["finding_detected"] * 3
    assert received(analyzed, "it_technician") == ["task_assigned", "task_overdue"]
    assert received(analyzed, "risk_approver") == ["exception_requested"]
    assert received(analyzed, "auditor") == []
    assert received(analyzed, "no_access") == []


def test_the_requester_learns_about_the_decision(analyzed):
    exception = an_exception(analyzed)
    exception.status = "approved"
    analyzed.commit()
    deliver(analyzed)
    types = received(analyzed, "security_analyst")
    assert types.count("exception_decided") == types.count("exception_ending") == 1


def test_an_outage_is_reported_once(analyzed):
    integration = analyzed.scalars(select(Integration)).first()
    integration.status = "failed"
    analyzed.commit()
    deliver(analyzed)
    deliver(analyzed)
    assert received(analyzed, "administrator").count("integration_failing") == 1
    # After a success, the next outage is a new one.
    integration.last_success_at = NOW + timedelta(minutes=1)
    analyzed.commit()
    deliver(analyzed)
    assert received(analyzed, "administrator").count("integration_failing") == 2


def test_reading_notifications(login, analyzed):
    deliver(analyzed)
    client = login("security_analyst")
    assert client.get(f"{API}/notifications/unread-count").json() == {"unread": 3}
    first = client.get(f"{API}/notifications").json()["items"][0]
    assert login("administrator").post(f"{API}/notifications/{first['id']}/read").status_code == 404
    assert client.post(f"{API}/notifications/{first['id']}/read").status_code == 204
    assert client.get(f"{API}/notifications", params={"is_read": "false"}).json()["total"] == 2
    assert client.post(f"{API}/notifications/read-all").status_code == 204
    assert client.get(f"{API}/notifications/unread-count").json() == {"unread": 0}
    restrict(analyzed, "security_analyst", "notifications:read")
    assert client.get(f"{API}/notifications").json()["total"] == 0


def test_notification_settings(login, analyzed):
    client = login("auditor")
    url = f"{API}/notification-settings"
    current = next(item for item in client.get(url).json() if item["site_id"] == str(site(analyzed).id))
    assert current["events"]["finding_detected"] is False
    current["events"]["finding_detected"] = True
    current["minimum_severity"] = "critical"
    for _ in range(2):  # saving again changes the same row
        assert client.put(url, json=current).json() == current
    deliver(analyzed)
    assert received(analyzed, "auditor") == ["finding_detected"]
    other = login("security_analyst")
    denied = other.put(url, json=current | {"site_id": str(site(analyzed, "BR01").id)})
    assert denied.status_code == 403


# --- Reports -----------------------------------------------------------------


def generate(db, client, kind, **body):
    response = client.post(f"{API}/reports", json={"site_id": str(site(db).id), "report_type": kind} | body)
    assert response.status_code == 202, response.text
    report_id = UUID(response.json()["id"])
    assert reports.generate(db, report_id, datetime.now(UTC)) == "completed"
    return report_id


@pytest.mark.parametrize("kind", list(reports.REPORTS))
def test_all_reports(login, analyzed, queued, kind):
    a_task(analyzed, due_at=NOW - timedelta(days=1))
    an_exception(analyzed)
    client = login("it_manager")
    report_id = generate(analyzed, client, kind)
    assert queued[-1] == report_id
    report = client.get(f"{API}/reports/{report_id}").json()
    assert report["status"] == "completed"
    assert report["coverage_summary"]["scope"].endswith("(HQ)")
    assert len(report["coverage_summary"]["figures"]) == 6
    assert report["coverage_summary"]["limitations"]
    figures = dict(report["summary"]["figures"])
    assert figures["Open findings"] == "4"
    assert figures["Remediation tasks"].startswith("open 1")
    assert report["summary"]["sections"]
    for section in report["summary"]["sections"]:
        assert all(len(row) == len(section["columns"]) for row in section["rows"])
    pdf = client.get(f"{API}/reports/{report_id}/pdf")
    assert (pdf.headers["content-type"], pdf.content[:5]) == ("application/pdf", b"%PDF-")
    csv = client.get(f"{API}/reports/{report_id}/csv").text
    assert "Known limitations" in csv
    downloads = select(func.count()).select_from(AuditLog).where(AuditLog.action == "report.downloaded")
    assert analyzed.scalar(downloads) == 2


def test_reports_contain_the_expected_records(login, analyzed):
    client = login("it_manager")
    report = client.get(f"{API}/reports/{generate(analyzed, client, 'weekly_posture')}").json()
    sections = {section["title"]: section for section in report["summary"]["sections"]}
    assert sections["Open findings by risk"]["total"] == 4
    assert len(sections["Policy results by asset count"]["rows"]) == 4
    inventory = client.get(f"{API}/reports/{generate(analyzed, client, 'asset_inventory')}").json()
    assert inventory["summary"]["sections"][0]["total"] == values(client)["assets", "total"]


def test_report_permissions(login, analyzed):
    manager = login("it_manager")
    inventory = generate(analyzed, manager, "asset_inventory")
    executive = generate(analyzed, manager, "monthly_executive")
    viewer = login("management_viewer")
    listed = [item["id"] for item in viewer.get(f"{API}/reports").json()["items"]]
    assert listed == [str(executive)]
    assert viewer.get(f"{API}/reports/{inventory}/csv").status_code == 404
    body = {"site_id": str(site(analyzed).id), "report_type": "monthly_executive"}
    assert viewer.post(f"{API}/reports", json=body).status_code == 403
    other_site = body | {"site_id": str(site(analyzed, "BR01").id)}
    assert login("security_analyst").post(f"{API}/reports", json=other_site).status_code == 403


def test_a_lost_permission_stops_the_report(login, analyzed):
    client = login("security_analyst")
    body = {"site_id": str(site(analyzed).id), "report_type": "asset_inventory"}
    report_id = UUID(client.post(f"{API}/reports", json=body).json()["id"])
    restrict(analyzed, "security_analyst", "reports:read")
    assert reports.generate(analyzed, report_id, datetime.now(UTC)) == "failed"
    assert analyzed.get(Report, report_id).summary is None


def test_report_limits_and_repetition(login, analyzed):
    client = login("it_manager")
    done = generate(analyzed, client, "risk_acceptance")
    assert reports.generate(analyzed, done, datetime.now(UTC)) is None
    body = {"site_id": str(site(analyzed).id), "report_type": "risk_acceptance"}
    first = client.post(f"{API}/reports", json=body).json()["id"]
    assert client.get(f"{API}/reports/{first}/pdf").json()["error"]["code"] == "report_not_ready"
    for _ in range(2):
        assert client.post(f"{API}/reports", json=body).status_code == 202
    assert client.post(f"{API}/reports", json=body).json()["error"]["code"] == "too_many_reports"
    assert reports.close_abandoned(analyzed, datetime.now(UTC)) == 0
    assert reports.close_abandoned(analyzed, datetime.now(UTC) + timedelta(hours=2)) == 3


def test_report_without_a_queue_fails_visibly(login, analyzed):
    client = login("it_manager")

    def broken():
        def enqueue(_):
            raise OperationalError("no broker")

        return enqueue

    client.app.dependency_overrides[get_report_queue] = broken
    body = {"site_id": str(site(analyzed).id), "report_type": "risk_acceptance"}
    assert client.post(f"{API}/reports", json=body).status_code == 503
    assert analyzed.scalars(select(Report.status)).all() == ["failed"]


# --- Audit log and settings --------------------------------------------------


def test_audit_log(login, analyzed):
    client = login("auditor")
    params = {"q": "integration.synchronized", "result": "success"}
    found = client.get(f"{API}/audit-logs", params=params).json()
    assert found["total"] == 8
    assert {item["action"] for item in found["items"]} == {"integration.synchronized"}
    future = (datetime.now(UTC) + timedelta(days=1)).isoformat()
    assert client.get(f"{API}/audit-logs", params={"occurred_from": future}).json()["total"] == 0
    export = client.get(f"{API}/audit-logs/export.csv", params=params)
    assert export.text.count("integration.synchronized") == 8
    assert client.get(f"{API}/audit-logs", params={"q": "audit_log.exported"}).json()["total"] == 1
    assert login("security_analyst").get(f"{API}/audit-logs").status_code == 403


def test_site_auditors_see_only_their_site(login, analyzed):
    restrict(analyzed, "security_analyst", "audit_logs:read")
    items = login("security_analyst").get(f"{API}/audit-logs", params={"limit": 100}).json()["items"]
    assert items
    assert {item["site_id"] for item in items} == {str(site(analyzed).id)}


def test_platform_settings_contain_no_secrets(login):
    response = login("auditor").get(f"{API}/platform-settings")
    assert response.json()["stale_after_hours"] == 72
    assert not any(word in response.text for word in ("password", "secret", "redis"))
    assert login("security_analyst").get(f"{API}/platform-settings").status_code == 403
