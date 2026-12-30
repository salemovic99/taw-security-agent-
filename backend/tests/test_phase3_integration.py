"""Phase 3 against a real PostgreSQL database."""

from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from sqlalchemy import func, select, text
from sqlalchemy.exc import DBAPIError

from app.models.findings import FindingEvidence, FindingHistory, RiskAssessment, RiskException, SecurityFinding
from app.models.identity import Site, User
from app.models.integrations import Evidence, Integration
from app.models.network import Asset, AssetCompliance, SoftwareInventory
from app.models.policies import PolicyVersion, SecurityEvaluation, SecurityPolicy
from app.models.remediation import RemediationTask
from app.models.vulnerabilities import VulnerabilityAdvisory, VulnerabilityMatch
from app.services import risk
from app.services.analysis import analyze_site
from app.services.integrations import run_sync

pytestmark = pytest.mark.integration
API = "/api/v1"
NOW = datetime.now(UTC).replace(microsecond=0) - timedelta(minutes=10)
ENCRYPTION = "Computers must be encrypted"


def hq(db) -> Site:
    return db.scalars(select(Site).where(Site.code == "HQ")).one()


def person(db, code: str) -> User:
    return db.scalars(select(User).where(User.identity_subject == code)).one()


def analyze(db, now=NOW):
    counts = analyze_site(db, hq(db).id, now)
    db.commit()
    return counts


def finding(db, title: str) -> SecurityFinding:
    return db.scalars(select(SecurityFinding).where(SecurityFinding.title == title)).one()


@pytest.fixture
def analyzed(seeded):
    for integration_id in seeded.scalars(select(Integration.id).order_by(Integration.integration_type)).all():
        run_sync(seeded, integration_id, scheduled=False, now=NOW, sleep=lambda _: None)
    analyze(seeded)
    return seeded


def new_evidence(db, item: SecurityFinding, observed_at=None) -> Evidence:
    evidence = Evidence(
        site_id=item.site_id,
        asset_id=item.asset_id,
        submitted_by=person(db, "it_technician").id,
        evidence_type="inspection",
        content_hash=uuid4().hex,
        observed_at=observed_at or datetime.now(UTC),
    )
    db.add(evidence)
    db.commit()
    return evidence


def move(client, item, status, **body):
    return client.post(f"{API}/findings/{item.id}/status", json={"status": status} | body)


def confirm(login, item):
    analyst = login("security_analyst")
    assert move(analyst, item, "in_review").status_code == 200
    assert move(analyst, item, "confirmed").status_code == 200
    return analyst


# --- Detection ---------------------------------------------------------------


def test_expected_findings(analyzed):
    titles = analyzed.scalars(select(SecurityFinding.title).order_by(SecurityFinding.title)).all()
    assert titles == [
        ENCRYPTION,
        "Demo Browser must be version 130.0 or newer",
        "Malware protection must be active",
        "Telnet must be disabled on switches",
    ]


def test_repeated_analysis_changes_nothing(analyzed):
    tables = (SecurityFinding, FindingHistory, FindingEvidence, RiskAssessment, SecurityEvaluation, VulnerabilityMatch)

    def state():
        return [analyzed.scalar(select(func.count()).select_from(t)) for t in tables] + [
            analyzed.scalar(select(func.sum(SecurityFinding.occurrence_count)))
        ]

    first = state()
    analyze(analyzed, NOW + timedelta(minutes=2))
    analyze(analyzed, NOW + timedelta(minutes=4))
    assert state() == first


def test_new_observation_updates_the_same_finding(analyzed):
    item = finding(analyzed, ENCRYPTION)
    row = analyzed.scalars(
        select(AssetCompliance).where(
            AssetCompliance.asset_id == item.asset_id, AssetCompliance.encryption_status == "disabled"
        )
    ).one()
    row.observed_at = NOW
    analyze(analyzed, NOW + timedelta(minutes=1))
    analyzed.refresh(item)
    assert (item.occurrence_count, item.last_seen_at) == (2, NOW)


def test_stale_information_is_unknown_and_closes_nothing(analyzed):
    analyze(analyzed, NOW + timedelta(days=30))
    item = finding(analyzed, ENCRYPTION)
    assert item.status == "new"
    latest = analyzed.scalars(
        select(SecurityEvaluation)
        .where(
            SecurityEvaluation.asset_id == item.asset_id,
            SecurityEvaluation.policy_version_id == item.policy_version_id,
        )
        .order_by(SecurityEvaluation.evaluated_at.desc())
        .limit(1)
    ).one()
    assert latest.result == "unknown"


# --- Lifecycle ---------------------------------------------------------------


def test_only_permitted_changes(login, analyzed):
    item = finding(analyzed, ENCRYPTION)
    analyst = login("security_analyst")
    assert move(analyst, item, "resolved", reason="It is solved").json()["error"]["code"] == "invalid_transition"
    assert move(analyst, item, "risk_accepted").status_code == 409
    assert move(analyst, item, "false_positive").json()["error"]["code"] == "reason_required"
    for role in ("it_technician", "auditor"):
        assert move(login(role), item, "in_review").status_code == 403
    assert move(login("it_manager"), item, "in_review").status_code == 200
    assert move(login("it_manager"), item, "confirmed").status_code == 403  # needs findings:validate


def test_resolution_needs_new_evidence_and_an_authorized_person(login, analyzed):
    item = finding(analyzed, ENCRYPTION)
    analyst = confirm(login, item)
    for status in ("remediation_planned", "in_progress", "awaiting_validation"):
        assert move(analyst, item, status).status_code == 200

    def resolve(client=analyst, evidence=None):
        body = {"reason": "Encryption was enabled"} | ({"evidence_id": str(evidence)} if evidence else {})
        response = move(client, item, "resolved", **body)
        return response.status_code, response.json().get("error", {}).get("code")

    detection = analyzed.scalars(
        select(FindingEvidence.evidence_id).where(FindingEvidence.finding_id == item.id)
    ).one()
    assert resolve() == (422, "evidence_required")
    assert resolve(evidence=detection) == (422, "evidence_not_new")
    old = new_evidence(analyzed, item, NOW - timedelta(days=5)).id
    assert resolve(evidence=old) == (422, "evidence_not_new")
    other = new_evidence(analyzed, finding(analyzed, "Telnet must be disabled on switches")).id
    assert resolve(evidence=other) == (422, "wrong_evidence")
    fresh = new_evidence(analyzed, item).id
    assert resolve(login("it_technician"), fresh)[0] == 403
    assert resolve(evidence=fresh)[0] == 200

    # The old observation does not reopen it, a new one does.
    later = datetime.now(UTC) + timedelta(minutes=1)
    analyze(analyzed, later)
    analyzed.refresh(item)
    assert item.status == "resolved"
    for row in analyzed.scalars(select(AssetCompliance).where(AssetCompliance.asset_id == item.asset_id)):
        row.observed_at = later
    analyze(analyzed, later)
    analyzed.refresh(item)
    assert (item.status, item.resolved_at) == ("reopened", None)


def test_every_change_is_in_the_history(login, analyzed):
    item = finding(analyzed, ENCRYPTION)
    analyst = confirm(login, item)
    detail = analyst.get(f"{API}/findings/{item.id}").json()
    assert [h["new_status"] for h in detail["history"]] == ["confirmed", "in_review", "new"]
    assert detail["history"][0]["actor_name"] == "Demo Security Analyst"
    assert "false_positive" in detail["allowed_changes"]
    with pytest.raises(DBAPIError, match="append-only"), analyzed.begin_nested():
        analyzed.execute(text("DELETE FROM finding_history"))


def test_false_positive_is_not_reopened_by_detection(login, analyzed):
    item = finding(analyzed, ENCRYPTION)
    move(login("security_analyst"), item, "false_positive", reason="Test device")
    for row in analyzed.scalars(select(AssetCompliance).where(AssetCompliance.asset_id == item.asset_id)):
        row.observed_at = NOW + timedelta(minutes=5)
    analyze(analyzed, NOW + timedelta(minutes=5))
    analyzed.refresh(item)
    assert item.status == "false_positive"


def test_owner_comment_and_export(login, analyzed):
    item = finding(analyzed, ENCRYPTION)
    analyst = login("security_analyst")
    owner = str(person(analyzed, "it_technician").id)
    assert analyst.patch(f"{API}/findings/{item.id}", json={"owner_id": owner}).json()["owner_id"] == owner
    assert analyst.patch(f"{API}/findings/{item.id}", json={"owner_id": str(uuid4())}).status_code == 404
    assert analyst.post(f"{API}/findings/{item.id}/comments", json={"comment": "Hello"}).status_code == 201
    assert item.finding_code in analyst.get(f"{API}/findings/export.csv", params={"status": "open"}).text


# --- Risk --------------------------------------------------------------------


def latest_risk(db, item) -> RiskAssessment:
    return db.scalars(
        select(RiskAssessment)
        .where(RiskAssessment.finding_id == item.id)
        .order_by(RiskAssessment.assessed_at.desc())
        .limit(1)
    ).one()


def test_risk_is_provisional_until_the_evidence_is_complete(login, analyzed):
    item = finding(analyzed, "Telnet must be disabled on switches")
    first = latest_risk(analyzed, item)
    assert first.is_provisional
    assert first.asset_criticality is None

    analyzed.get(Asset, item.asset_id).criticality = 60
    analyzed.commit()
    body = {"finding_id": str(item.id), "threat_relevance": 20, "justification": "No known attacks"}
    response = login("security_analyst").post(f"{API}/risk-assessments", json=body)
    assert response.status_code == 201, response.text
    result = response.json()
    # 80 x 30% + 60 x 25% + 30 x 20% + 20 x 15% + 100 x 10%
    assert (result["calculated_score"], result["risk_level"], result["is_provisional"]) == (58, "medium", False)

    # The analyst's value survives the next calculation.
    analyze(analyzed, datetime.now(UTC) + timedelta(minutes=1))
    assert latest_risk(analyzed, item).threat_relevance == 20


def test_incomplete_risk_cannot_be_adjusted_to_low(login, analyzed):
    item = finding(analyzed, ENCRYPTION)
    body = {"finding_id": str(item.id), "adjusted_score": 10, "justification": "Not important"}
    analyst = login("security_analyst")
    assert analyst.post(f"{API}/risk-assessments", json=body).json()["error"]["code"] == "provisional_low"
    assert login("it_manager").post(f"{API}/risk-assessments", json=body).status_code == 403


def test_scoring_version(login, analyzed):
    scoring = login("auditor").get(f"{API}/risk-scoring").json()
    assert scoring["version"] == 1
    assert scoring["severity_thresholds"] == {"critical": 85, "high": 65, "medium": 40}


def exception_body(item, days=30):
    return {
        "finding_id": str(item.id),
        "justification": "Replacement is ordered",
        "expires_at": (datetime.now(UTC) + timedelta(days=days)).isoformat(),
    }


def test_exception_lifecycle(login, analyzed):
    item = finding(analyzed, ENCRYPTION)
    analyst = login("security_analyst")
    url = f"{API}/risk-exceptions"
    assert analyst.post(url, json=exception_body(item)).json()["error"]["code"] == "not_acceptable"
    confirm(login, item)
    assert analyst.post(url, json=exception_body(item, days=400)).status_code == 422
    created = analyst.post(url, json=exception_body(item))
    assert created.status_code == 201, created.text
    assert analyst.post(url, json=exception_body(item)).json()["error"]["code"] == "exception_exists"

    decision = f"{url}/{created.json()['id']}/decision"
    approve = {"decision": "approved", "reason": "Accepted for now"}
    for role in ("security_analyst", "administrator", "it_manager"):
        assert login(role).post(decision, json=approve).status_code == 403
    assert login("risk_approver").post(decision, json=approve).status_code == 200
    analyzed.refresh(item)
    assert item.status == "risk_accepted"

    assert risk.expire_exceptions(analyzed, datetime.now(UTC) + timedelta(days=31)) == 1
    assert risk.expire_exceptions(analyzed, datetime.now(UTC) + timedelta(days=31)) == 0
    analyzed.commit()
    assert item.status == "reopened"
    assert analyzed.scalars(select(RiskException.status)).one() == "expired"


# --- Remediation -------------------------------------------------------------


def test_task_flow(login, analyzed):
    item = finding(analyzed, ENCRYPTION)
    technician = person(analyzed, "it_technician")
    analyst = login("security_analyst")
    body = {"finding_id": str(item.id), "title": "Enable encryption", "assigned_to": str(technician.id)}
    assert analyst.post(f"{API}/remediation-tasks", json=body).json()["error"]["code"] == "not_confirmed"
    confirm(login, item)
    auditor = str(person(analyzed, "auditor").id)
    refused = analyst.post(f"{API}/remediation-tasks", json=body | {"assigned_to": auditor})
    assert refused.json()["error"]["code"] == "cannot_be_assigned"
    task = analyst.post(f"{API}/remediation-tasks", json=body).json()
    assert item.status == "remediation_planned"

    def change(client, status, **extra):
        return client.post(f"{API}/remediation-tasks/{task['id']}/status", json={"status": status} | extra)

    worker = login("it_technician")
    assert change(worker, "verified").status_code == 409
    assert change(worker, "in_progress").status_code == 200
    assert item.status == "in_progress"
    assert change(worker, "completed").json()["allowed_changes"] == []
    assert item.status == "awaiting_validation"
    assert change(worker, "verified").status_code == 403

    fresh = str(new_evidence(analyzed, item).id)
    resolve = {"reason": "Checked on the device", "evidence_id": fresh}
    assert move(analyst, item, "resolved", **resolve).json()["error"]["code"] == "tasks_unfinished"
    assert change(analyst, "verified", evidence_id=fresh).status_code == 200
    assert move(analyst, item, "resolved", **resolve).status_code == 200


def test_only_the_assigned_technician_works_on_a_task(login, analyzed):
    item = finding(analyzed, ENCRYPTION)
    analyst = confirm(login, item)
    body = {"finding_id": str(item.id), "title": "Unassigned"}
    task = analyst.post(f"{API}/remediation-tasks", json=body).json()
    url = f"{API}/remediation-tasks/{task['id']}/status"
    refused = login("it_technician").post(url, json={"status": "in_progress"})
    assert refused.json()["error"]["code"] == "not_assigned"
    names = {p["display_name"] for p in analyst.get(
        f"{API}/remediation-assignees", params={"site_id": str(item.site_id)}
    ).json()}
    assert "Demo IT Technician" in names
    assert "Demo Auditor" not in names
    assert analyzed.scalars(select(RemediationTask.status)).one() == "open"


# --- Policies ----------------------------------------------------------------


def policy_body(**extra):
    return {
        "code": "DEMO-POLICY",
        "name": "Devices must be managed",
        "default_severity": "low",
        "rule": {"check": "asset", "field": "management_status", "allowed": ["managed"]},
    } | extra


def test_policy_needs_approval_by_somebody_else(login, analyzed):
    admin = login("administrator")
    created = admin.post(f"{API}/security-policies", json=policy_body())
    assert created.status_code == 201, created.text
    policy = created.json()
    assert policy["status"] == "draft"
    version = admin.get(f"{API}/policy-versions", params={"policy_id": policy["id"]}).json()[0]
    publish = f"{API}/policy-versions/{version['id']}/publish"
    assert admin.post(publish).json()["error"]["code"] == "own_version"
    assert login("security_analyst").post(publish).status_code == 403
    assert login("it_manager").post(publish).json()["status"] == "published"
    assert admin.post(f"{API}/security-policies", json=policy_body()).status_code == 409


def test_new_version_keeps_the_finding(login, analyzed):
    policy = analyzed.scalars(select(SecurityPolicy).where(SecurityPolicy.code == "ENDPOINT-ENCRYPTION")).one()
    content = {
        "default_severity": "critical",
        "rule": {"check": "compliance", "field": "encryption_status", "allowed": ["enabled"]},
        "applicability": {"asset_types": ["laptop"]},
    }
    url = f"{API}/security-policies/{policy.id}/versions"
    version = login("administrator").post(url, json=content).json()
    assert login("administrator").post(url, json=content).json()["error"]["code"] == "draft_exists"
    login("it_manager").post(f"{API}/policy-versions/{version['id']}/publish")
    analyze(analyzed, NOW + timedelta(minutes=1))
    assert finding(analyzed, ENCRYPTION).severity == "critical"
    states = analyzed.scalars(
        select(PolicyVersion.status).where(PolicyVersion.policy_id == policy.id).order_by(PolicyVersion.version)
    ).all()
    assert states == ["superseded", "published"]


def test_analyst_manages_policies_only_for_the_own_site(login, analyzed):
    analyst = login("security_analyst")
    assert analyst.post(f"{API}/security-policies", json=policy_body()).status_code == 403
    own = policy_body(site_id=str(hq(analyzed).id))
    assert analyst.post(f"{API}/security-policies", json=own).status_code == 201


def test_requested_evaluation(login, analyzed, queued):
    body = {"site_id": str(hq(analyzed).id)}
    assert login("auditor").post(f"{API}/security-evaluations/run", json=body).status_code == 403
    assert login("security_analyst").post(f"{API}/security-evaluations/run", json=body).status_code == 202
    assert queued == [hq(analyzed).id]


# --- Vulnerabilities ---------------------------------------------------------


def match_for(db, identifier: str) -> VulnerabilityMatch:
    return db.scalars(
        select(VulnerabilityMatch)
        .join(VulnerabilityAdvisory, VulnerabilityAdvisory.id == VulnerabilityMatch.advisory_id)
        .where(VulnerabilityAdvisory.advisory_identifier == identifier)
    ).one()


def test_matches_are_candidates_until_confirmed(login, analyzed):
    browser, firmware = match_for(analyzed, "DEMO-2026-0001"), match_for(analyzed, "DEMO-2026-0002")
    assert (browser.match_status, firmware.match_status) == ("candidate", "candidate")
    assert analyzed.get(Asset, firmware.asset_id).display_name == "HQ Access Switch"
    count = select(func.count()).where(SecurityFinding.source_type == "vulnerability")
    assert analyzed.scalar(count) == 0
    url = f"{API}/vulnerability-matches/{browser.id}"
    assert login("it_technician").patch(url, json={"match_status": "confirmed"}).status_code == 403
    assert login("security_analyst").patch(url, json={"match_status": "confirmed"}).status_code == 200
    assert analyzed.scalar(count) == 1
    analyze(analyzed, datetime.now(UTC) + timedelta(minutes=1))
    assert analyzed.scalar(count) == 1


def test_an_update_does_not_close_the_match_silently(login, analyzed):
    match = match_for(analyzed, "DEMO-2026-0001")
    analyzed.get(SoftwareInventory, match.software_inventory_id).version = "131.0"
    analyze(analyzed, NOW + timedelta(minutes=1))
    analyzed.refresh(match)
    assert match.match_status == "candidate"
    assert "no longer affected" in match.matching_reason


# --- Scope -------------------------------------------------------------------


@pytest.mark.parametrize(
    "path",
    [
        "findings",
        "findings/export.csv",
        "security-policies",
        "security-evaluations",
        "vulnerability-advisories",
        "vulnerability-matches",
        "risk-exceptions",
        "remediation-tasks",
        "risk-scoring",
    ],
)
def test_every_list_needs_a_role(login, analyzed, path):
    assert login("no_access").get(f"{API}/{path}").status_code == 403
    assert login("auditor").get(f"{API}/{path}").status_code == 200


def test_findings_of_other_sites_are_hidden(login, analyzed):
    branch = analyzed.scalars(select(Site).where(Site.code == "BR01")).one()
    item = SecurityFinding(
        site_id=branch.id, fingerprint="x", finding_code="F-BRANCH", title="Branch problem", severity="high"
    )
    analyzed.add(item)
    analyzed.commit()
    analyst = login("security_analyst")
    assert analyst.get(f"{API}/findings/{item.id}").status_code == 403
    assert move(analyst, item, "in_review").status_code == 403
    codes = {f["finding_code"] for f in analyst.get(f"{API}/findings").json()["items"]}
    assert codes and "F-BRANCH" not in codes
    assert analyst.get(f"{API}/findings/{uuid4()}").status_code == 404


def test_findings_can_be_sorted_and_filtered(login, analyzed):
    client = login("auditor")
    for sort in ("finding_code", "title", "severity", "risk_score", "last_seen_at", "due_at"):
        assert client.get(f"{API}/findings", params={"sort": sort, "order": "desc"}).status_code == 200
    worst = client.get(f"{API}/findings", params={"sort": "severity", "order": "desc"}).json()["items"][0]
    assert worst["severity"] == "critical"
    params = {"q": "telnet", "status": "open", "risk_level": "high"}
    assert client.get(f"{API}/findings", params=params).json()["total"] == 1
    assert client.get(f"{API}/findings", params={"overdue": True}).json()["total"] == 0


def test_compliance_list(login, analyzed):
    client = login("auditor")
    page = client.get(f"{API}/endpoint-compliance", params={"compliance_status": "noncompliant"}).json()
    assert [(i["asset_name"].lower(), i["source_name"]) for i in page["items"]] == [
        ("hq-lt-002", "Microsoft Intune (mock)")
    ]
