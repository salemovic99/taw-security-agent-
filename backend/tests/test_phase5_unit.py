from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest

from app.domain.access import Access
from app.domain.csv_text import csv_text
from app.domain.permissions import ALL_PERMISSIONS, DEFAULT_ROLES
from app.domain.riyadh import riyadh
from app.models.operations import NotificationSetting, Report
from app.services import notifications, reports
from app.services.notifications import Event, preferences
from app.services.report_files import PDF_ROWS, as_csv, as_pdf

NOW = datetime(2026, 12, 31, 22, 30, tzinfo=UTC)
SITE = uuid4()


def access(role: str) -> Access:
    return Access(by_site={SITE: DEFAULT_ROLES[role].permissions})


def report(rows=None) -> Report:
    rows = [["=1+1", "تقرير أمني", "Unknown"]] if rows is None else rows
    return Report(
        report_type="asset_inventory",
        report_title="Asset Inventory Report",
        period_start=NOW - timedelta(days=30),
        period_end=NOW,
        generated_at=NOW,
        classification="confidential",
        status="completed",
        summary={
            "figures": [["Open findings", "4"]],
            "sections": [{"title": "Assets", "columns": ["Name", "Type", "Zone"], "rows": rows, "total": len(rows)}],
        },
        coverage_summary={
            "scope": "Headquarters (HQ)",
            "figures": [["Assets in use", "1"]],
            "limitations": ["Devices that no source reports are not included."],
        },
    )


def test_dates_are_shown_in_riyadh_time():
    assert riyadh(NOW) == "2027-01-01 01:30"
    assert riyadh(None) == "Unknown"


def test_csv_text_protects_against_formulas():
    assert csv_text([["=1+1", "ok"]]) == "\ufeff'=1+1,ok\r\n"


def test_report_csv_contains_everything_that_is_required():
    content = as_csv(report()).decode()
    required = ("Headquarters (HQ)", "Open findings,4", "Assets in use,1", "Known limitations", "تقرير أمني", "'=1+1")
    for part in required:
        assert part in content


@pytest.mark.parametrize(
    "rows",
    [
        None,
        [],
        [["word " * 400, "x" * 500, "ok"]],
        [[f"asset-{number}", "switch", "Management"] for number in range(PDF_ROWS + 5)],
    ],
    ids=["arabic", "empty", "long texts", "many rows"],
)
def test_report_pdf_can_be_created(rows):
    content = as_pdf(report(rows))
    assert content.startswith(b"%PDF-")
    assert len(content) > 5000


def test_there_are_ten_reports_with_known_permissions():
    assert len(reports.REPORTS) == 10
    for definition in reports.REPORTS.values():
        assert set(definition.permissions) <= ALL_PERMISSIONS


def test_management_reads_the_executive_report_but_not_the_inventory():
    viewer = access("management_viewer")
    assert reports.allowed(viewer, reports.READ, "monthly_executive", SITE)
    assert not reports.allowed(viewer, reports.READ, "asset_inventory", SITE)
    assert not reports.allowed(viewer, reports.GENERATE, "monthly_executive", SITE)


def event(kind="finding_detected", severity="high"):
    return Event(kind, SITE, "key", "title", "message", severity=severity)


def test_people_with_the_responsibility_are_informed_by_default():
    assert preferences(access("security_analyst"), SITE, None).want(event())
    assert not preferences(access("auditor"), SITE, None).want(event())
    assert preferences(access("it_technician"), SITE, None).want(event("task_assigned", None))


def test_choices_replace_the_defaults():
    chosen = NotificationSetting(
        is_enabled=True, minimum_severity="medium", event_preferences={"finding_detected": True, "unknown": True}
    )
    wishes = preferences(access("auditor"), SITE, chosen)
    assert wishes.want(event(severity="medium"))
    assert not wishes.want(event(severity="low"))
    assert not wishes.want(event("integration_failing", None))
    chosen.is_enabled = False
    assert not preferences(access("auditor"), SITE, chosen).want(event())


def test_every_event_needs_a_known_permission():
    for rule in notifications.RULES.values():
        assert {rule.permission, rule.responsible or rule.permission} <= ALL_PERMISSIONS
