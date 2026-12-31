"""Every endpoint, for every role, for people of other sites and for other organizations.

ENDPOINTS repeats the permissions on purpose instead of reading them from the code: a change of a permission must
be made in both places. A new endpoint without an entry here fails the first test.
"""

from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.api.deps import DEV_ISSUER
from app.domain.permissions import ALL_PERMISSIONS, DEFAULT_ROLES, RESTRICTED_PERMISSIONS
from app.main import create_app
from app.models.ai import AiAnalysis, AiConversation, AiModel, AiRun
from app.models.findings import RiskException, SecurityFinding
from app.models.identity import Organization, Role, RoleAssignment, Site, User
from app.models.integrations import Evidence, Integration
from app.models.network import Asset, AssetRelationship, NetworkZone
from app.models.operations import Notification, Report
from app.models.policies import PolicyVersion, SecurityPolicy
from app.models.remediation import RemediationTask
from app.models.vulnerabilities import VulnerabilityMatch
from app.services import identity, knowledge
from app.services.analysis import analyze_site
from app.services.integrations import run_sync

API = "/api/v1"
NOW = datetime.now(UTC).replace(microsecond=0) - timedelta(minutes=10)

# How far the permission must reach.
LIST = "list"  # any site; the answer contains only permitted records
SITE = "site"  # the site of the record
OWN = "own"  # like SITE, and the record belongs to the person
ORGANIZATION = "organization"  # the whole organization

Records = dict[str, Any]
Values = Callable[[Records], dict[str, Any]]


@dataclass(frozen=True)
class Endpoint:
    method: str
    path: str
    needs: tuple[str, ...]  # all of them; "a|b" means one of the two
    scope: str
    body: Values | None = None
    params: Values | None = None
    # Replaces a record in the path, for example a draft instead of an approved document.
    instead: dict[str, str] = field(default_factory=dict)

    @property
    def key(self) -> str:
        return f"{self.method} {self.path}"

    def permitted(self, role: str) -> bool:
        definition = DEFAULT_ROLES.get(role)
        if definition is None:
            return not self.needs
        if self.scope == ORGANIZATION and not definition.organization_wide:
            return False
        return all(any(code in definition.permissions for code in need.split("|")) for need in self.needs)

    def send(self, client: TestClient, records: Records):
        names = records | {name: records[other] for name, other in self.instead.items()}
        return client.request(
            self.method,
            API + self.path.format_map(names),
            json=self.body(records) if self.body else None,
            params=self.params(records) if self.params else None,
        )


def get(path: str, *needs: str, scope: str = LIST, **more: Any) -> Endpoint:
    return Endpoint("GET", path, needs, scope, **more)


def post(path: str, *needs: str, scope: str = SITE, **more: Any) -> Endpoint:
    return Endpoint("POST", path, needs, scope, **more)


def patch(path: str, *needs: str, scope: str = SITE, **more: Any) -> Endpoint:
    return Endpoint("PATCH", path, needs, scope, **more)


def at_site(records: Records) -> dict[str, Any]:
    return {"site_id": records["site_id"]}


def of_finding(records: Records) -> dict[str, Any]:
    return {"finding_id": records["finding_id"]}


RULE = {"check": "asset", "field": "management_status", "allowed": ["managed"]}
REASON = "Example reason for the test"
REPORT = ("reports:read", "findings:read", "remediation:read", "risk:read", "risk_exceptions:read")

PUBLIC = {
    "GET /health/live",
    "GET /health/ready",
    "GET /auth/config",
    "GET /auth/login",
    "GET /auth/callback",
    "POST /auth/dev-login",
}
# Tested separately, because it ends the session.
LOGOUT = "POST /auth/logout"
# Defined for later. They must not be used without a test here.
UNUSED_PERMISSIONS = {"risk:configure", "notifications:manage"}

ENDPOINTS = [
    get("/auth/me"),
    get("/dashboard"),
    get("/search", params=lambda r: {"q": "HQ Core Switch"}),
    # Users and roles
    get("/users", "users:read", scope=ORGANIZATION),
    get("/users/{user_id}", "users:read", scope=ORGANIZATION),
    patch("/users/{user_id}", "users:manage", scope=ORGANIZATION, body=lambda r: {"is_active": True}),
    get("/users/{user_id}/role-assignments", "users:read", scope=ORGANIZATION),
    post(
        "/users/{user_id}/role-assignments",
        "role_assignments:manage",
        scope=ORGANIZATION,
        body=lambda r: {"role_id": r["role_id"], "site_id": r["site_id"]},
    ),
    Endpoint("DELETE", "/role-assignments/{assignment_id}", ("role_assignments:manage",), ORGANIZATION),
    get("/roles", "roles:read", scope=ORGANIZATION),
    post(
        "/roles",
        "roles:manage",
        scope=ORGANIZATION,
        body=lambda r: {"code": "matrix_new", "name": "New", "permissions": ["assets:read"]},
    ),
    Endpoint(
        "PUT",
        "/roles/{role_id}/permissions",
        ("roles:manage",),
        ORGANIZATION,
        body=lambda r: {"permissions": ["sites:read"]},
    ),
    get("/permissions", "roles:read", scope=ORGANIZATION),
    # Organization, sites and network
    get("/organizations", "organizations:read", scope=ORGANIZATION),
    patch(
        "/organizations/{organization_id}",
        "organizations:manage",
        scope=ORGANIZATION,
        body=lambda r: {"description": "Changed"},
    ),
    get("/platform-settings", "organizations:read", scope=ORGANIZATION),
    get("/sites", "sites:read"),
    post("/sites", "sites:manage", scope=ORGANIZATION, body=lambda r: {"code": "BR99", "name": "New"}),
    patch("/sites/{site_id}", "sites:manage", scope=ORGANIZATION, body=lambda r: {"address": "Changed"}),
    get("/network-zones", "network_zones:read"),
    get("/network-zones/export.csv", "network_zones:read"),
    post(
        "/network-zones",
        "network_zones:manage",
        body=lambda r: at_site(r) | {"name": "New", "zone_type": "guest"},
    ),
    patch("/network-zones/{zone_id}", "network_zones:manage", body=lambda r: {"purpose": "Changed"}),
    get("/assets", "assets:read"),
    get("/assets/export.csv", "assets:read"),
    post(
        "/assets",
        "assets:manage",
        body=lambda r: at_site(r) | {"display_name": "New", "asset_type": "printer"},
    ),
    get("/assets/{asset_id}", "assets:read", scope=SITE),
    patch("/assets/{asset_id}", "assets:manage", body=lambda r: {"criticality": 50}),
    get("/asset-interfaces", "assets:read"),
    get("/software-inventory", "assets:read"),
    get("/endpoint-compliance", "compliance:read"),
    get("/configuration-snapshots", "evidence:read"),
    get("/security-events", "security_events:read"),
    get("/asset-relationships", "topology:read"),
    patch(
        "/asset-relationships/{relationship_id}",
        "topology:manage",
        body=lambda r: {"verification_status": "verified"},
    ),
    get("/topology", "topology:read", scope=SITE, params=at_site),
    get("/evidence", "evidence:read"),
    get("/evidence/{evidence_id}", "evidence:read", scope=SITE),
    post(
        "/evidence",
        "evidence:submit",
        body=lambda r: at_site(r)
        | {"evidence_type": "manual", "observed_at": NOW.isoformat(), "payload": {"note": "Example"}},
    ),
    # Integrations
    get("/integration-types", "integrations:read"),
    get("/integrations", "integrations:read"),
    get("/integration-runs", "integrations:read"),
    post(
        "/integrations",
        "integrations:manage",
        body=lambda r: at_site(r) | {"name": "New", "integration_type": r["integration_type"]},
    ),
    patch("/integrations/{integration_id}", "integrations:manage", body=lambda r: {"sync_interval_minutes": 30}),
    post("/integrations/{integration_id}/check", "integrations:sync"),
    post("/integrations/{integration_id}/sync", "integrations:sync"),
    # Policies and evaluations
    get("/security-policies", "policies:read"),
    post(
        "/security-policies",
        "policies:manage",
        body=lambda r: at_site(r) | {"code": "MATRIX-NEW", "name": "New", "rule": RULE, "default_severity": "low"},
    ),
    patch("/security-policies/{policy_id}", "policies:manage", body=lambda r: {"description": "Changed"}),
    get("/policy-versions", "policies:read", params=lambda r: {"policy_id": r["policy_id"]}),
    post("/policy-versions/{version_id}/{decision}", "policies:approve"),
    post(
        "/security-policies/{policy_id}/versions",
        "policies:manage",
        body=lambda r: {"rule": RULE, "default_severity": "low"},
    ),
    post("/security-policies/{policy_id}/retire", "policies:approve"),
    get("/security-evaluations", "evaluations:read"),
    post("/security-evaluations/run", "evaluations:run", body=at_site),
    # Vulnerabilities
    get("/vulnerability-advisories", "vulnerabilities:read"),
    get("/vulnerability-matches", "vulnerabilities:read"),
    patch(
        "/vulnerability-matches/{match_id}",
        "vulnerabilities:review",
        body=lambda r: {"match_status": "rejected"},
    ),
    # Findings, risk and remediation
    get("/findings", "findings:read"),
    get("/findings/export.csv", "findings:read"),
    get("/findings/{finding_id}", "findings:read", scope=SITE),
    patch("/findings/{finding_id}", "findings:triage", body=lambda r: {"due_at": "2099-01-01T00:00:00Z"}),
    post(
        "/findings/{finding_id}/status",
        "findings:read",
        "findings:triage",
        body=lambda r: {"status": "in_review"},
    ),
    post("/findings/{finding_id}/comments", "findings:comment", body=lambda r: {"comment": "Example"}),
    get("/risk-scoring", "risk:read"),
    get("/risk-assessments", "risk:read", scope=SITE, params=of_finding),
    post("/risk-assessments", "risk:assess", body=lambda r: of_finding(r) | {"justification": REASON}),
    get("/risk-exceptions", "risk_exceptions:read"),
    post(
        "/risk-exceptions/{exception_id}/decision",
        "risk_exceptions:approve",
        body=lambda r: {"decision": "rejected", "reason": REASON},
    ),
    post(
        "/risk-exceptions",
        "risk_exceptions:request",
        body=lambda r: of_finding(r)
        | {"justification": REASON, "expires_at": (datetime.now(UTC) + timedelta(days=30)).isoformat()},
    ),
    get("/remediation-tasks", "remediation:read"),
    get("/remediation-assignees", "remediation:manage", scope=SITE, params=at_site),
    post("/remediation-tasks", "remediation:manage", body=lambda r: of_finding(r) | {"title": "New"}),
    patch("/remediation-tasks/{task_id}", "remediation:manage", body=lambda r: {"priority": "high"}),
    post(
        "/remediation-tasks/{task_id}/status",
        "remediation:read",
        "remediation:work|remediation:manage",
        body=lambda r: {"status": "in_progress"},
    ),
    # AI
    post(
        "/ai/analyses",
        "ai:use",
        "findings:read",
        body=lambda r: of_finding(r) | {"agent_type": "security_analysis"},
    ),
    get("/ai/analyses", "ai:use"),
    get("/ai/analyses/{analysis_id}", "ai:use", "findings:read", scope=SITE),
    post(
        "/ai/analyses/{analysis_id}/review",
        "ai:use",
        "ai:review",
        "findings:read",
        body=lambda r: {"decision": "accepted"},
    ),
    get("/ai/runs", "ai:use"),
    get("/ai/conversations", "ai:use"),
    post("/ai/conversations", "ai:use", body=at_site),
    patch("/ai/conversations/{conversation_id}", "ai:use", scope=OWN, body=lambda r: {"title": "Changed"}),
    get("/ai/messages", "ai:use", scope=OWN, params=lambda r: {"conversation_id": r["conversation_id"]}),
    post(
        "/ai/messages",
        "ai:use",
        scope=OWN,
        body=lambda r: {"conversation_id": r["conversation_id"], "content": "Which problems are open?"},
    ),
    # Documents
    get("/knowledge-documents", "knowledge:read"),
    post(
        "/knowledge-documents",
        "knowledge:manage",
        body=lambda r: at_site(r)
        | {"title": "New", "document_type": "policy", "version": "1", "content": "Example text"},
    ),
    get("/knowledge-documents/{document_id}", "knowledge:read", scope=SITE),
    post(
        "/knowledge-documents/{document_id}/decision",
        "knowledge:read",
        "knowledge:approve",
        body=lambda r: {"decision": "approved"},
        instead={"document_id": "draft_id"},
    ),
    post("/knowledge-documents/{document_id}/retire", "knowledge:read", "knowledge:approve"),
    # Notifications, reports and audit log
    get("/notifications", "notifications:read"),
    get("/notifications/unread-count", "notifications:read"),
    post("/notifications/{notification_id}/read", "notifications:read", "findings:read", scope=OWN),
    post("/notifications/read-all", "notifications:read", scope=LIST),
    get("/notification-settings", "notifications:read"),
    Endpoint(
        "PUT",
        "/notification-settings",
        ("notifications:read",),
        SITE,
        body=lambda r: at_site(r) | {"is_enabled": True, "minimum_severity": "high", "events": {}},
    ),
    get("/report-types", "reports:read"),
    get("/reports", "reports:read"),
    post(
        "/reports",
        "reports:generate",
        *REPORT[1:],
        body=lambda r: at_site(r) | {"report_type": "risk_acceptance"},
    ),
    get("/reports/{report_id}", *REPORT, scope=SITE),
    get("/reports/{report_id}/{file_format}", *REPORT, scope=SITE),
    get("/audit-logs", "audit_logs:read"),
    get("/audit-logs/export.csv", "audit_logs:read"),
]
CHANGES = [endpoint for endpoint in ENDPOINTS if endpoint.method != "GET"]


# --- Completeness, without a database ----------------------------------------


def test_every_endpoint_is_in_the_table():
    documented = {
        f"{method.upper()} {path.removeprefix(API)}"
        for path, methods in create_app().openapi()["paths"].items()
        for method in methods
    }
    listed = [endpoint.key for endpoint in ENDPOINTS]
    assert len(listed) == len(set(listed))
    assert documented == set(listed) | PUBLIC | {LOGOUT}


def test_every_permission_is_used():
    used = {code for endpoint in ENDPOINTS for need in endpoint.needs for code in need.split("|")}
    # Needed for one status change only: see test_phase3_integration.py.
    elsewhere = {"findings:validate", "remediation:verify"}
    assert used | elsewhere | UNUSED_PERMISSIONS == ALL_PERMISSIONS
    assert not used & UNUSED_PERMISSIONS


def test_every_endpoint_is_open_to_somebody_and_closed_to_somebody():
    """Otherwise a mistake in the request itself could look like a refusal."""
    for endpoint in ENDPOINTS:
        assert any(endpoint.permitted(role) for role in DEFAULT_ROLES), endpoint.key
        if endpoint.needs:
            assert not endpoint.permitted("no_access"), endpoint.key


# --- Records -----------------------------------------------------------------


def site(db, code="HQ") -> Site:
    return db.scalars(select(Site).where(Site.code == code)).one()


def person(db, code) -> User:
    return db.scalars(select(User).where(User.identity_subject == code)).one()


@pytest.fixture
def analyzed(seeded):
    for integration_id in seeded.scalars(select(Integration.id).order_by(Integration.integration_type)).all():
        run_sync(seeded, integration_id, scheduled=False, now=NOW, sleep=lambda _: None)
    analyze_site(seeded, site(seeded).id, NOW)
    seeded.commit()
    return seeded


def make_records(db, owner: User) -> Records:
    """One record of each kind at headquarters. Private ones belong to the owner."""
    hq = site(db)

    def save(record):
        db.add(record)
        db.flush()
        return record

    def first(model, *conditions):
        return db.scalars(select(model).where(model.site_id == hq.id, *conditions).order_by(model.id)).first()

    finding = first(SecurityFinding, SecurityFinding.status == "new")
    integration = first(Integration)
    # Neither the owner nor any tested role made these, so nobody is refused for approving their own work.
    maker = person(db, "no_access")
    target = save(
        User(
            organization_id=hq.organization_id,
            identity_issuer=DEV_ISSUER,
            identity_subject="target",
            email="target@example.test",
        )
    )
    role = identity.create_role(
        db,
        person(db, "administrator"),
        code="matrix_role",
        name="Custom",
        description=None,
        permissions=["assets:read"],
    )
    built_in = db.scalars(
        select(Role).where(Role.organization_id == hq.organization_id, Role.code == "it_technician")
    ).one()
    policy = save(
        SecurityPolicy(
            organization_id=hq.organization_id, site_id=hq.id, code="MATRIX", name="Example", status="draft"
        )
    )
    version = save(
        PolicyVersion(policy_id=policy.id, version=1, expected_state=RULE, default_severity="low", status="draft")
    )
    documents = [
        knowledge.add(
            db,
            hq.organization_id,
            "Example text",
            site_id=hq.id,
            title=f"Example {status}",
            document_type="policy",
            classification="internal",
            version="1",
            status=status,
        )
        for status in ("approved", "draft")
    ]
    model = save(AiModel(model_identifier="matrix-model"))
    run = save(
        AiRun(
            site_id=hq.id,
            actor_id=maker.id,
            model_id=model.id,
            finding_id=finding.id,
            agent_type="security_analysis",
            status="completed",
            started_at=NOW,
        )
    )
    analysis = save(
        AiAnalysis(
            ai_run_id=run.id,
            finding_id=finding.id,
            summary="Example",
            structured_output={"permissions": ["findings:read"]},
            review_status="pending",
        )
    )
    report = save(
        Report(
            site_id=hq.id,
            requested_by=maker.id,
            report_type="risk_acceptance",
            report_title="Risk Acceptance Report",
            period_start=NOW - timedelta(days=30),
            period_end=NOW,
            generated_at=NOW,
            classification="confidential",
            status="completed",
            summary={"figures": [], "sections": []},
            coverage_summary={"scope": "Example", "figures": [], "limitations": []},
        )
    )
    match = db.scalars(
        select(VulnerabilityMatch)
        .join(Asset, Asset.id == VulnerabilityMatch.asset_id)
        .where(Asset.site_id == hq.id)
        .order_by(VulnerabilityMatch.id)
    ).first()
    made = {
        "assignment_id": save(RoleAssignment(user_id=target.id, role_id=built_in.id, site_id=hq.id)),
        "exception_id": save(
            RiskException(
                finding_id=finding.id,
                requested_by=maker.id,
                justification=REASON,
                expires_at=datetime.now(UTC) + timedelta(days=30),
            )
        ),
        "task_id": save(
            RemediationTask(
                finding_id=finding.id,
                task_code="T-MATRIX",
                title="Example",
                status="open",
                assigned_to=person(db, "it_technician").id,
            )
        ),
        "conversation_id": save(AiConversation(site_id=hq.id, user_id=owner.id, status="active")),
        "notification_id": save(
            Notification(
                site_id=hq.id,
                recipient_id=owner.id,
                finding_id=finding.id,
                notification_type="finding_detected",
                channel="in_app",
                title="Example",
                deduplication_key="matrix",
            )
        ),
        "site_id": hq,
        "asset_id": first(Asset),
        "zone_id": first(NetworkZone),
        "relationship_id": first(AssetRelationship),
        "evidence_id": first(Evidence),
        "integration_id": integration,
        "finding_id": finding,
        "match_id": match,
        "policy_id": policy,
        "version_id": version,
        "document_id": documents[0],
        "draft_id": documents[1],
        "analysis_id": analysis,
        "report_id": report,
        "role_id": role,
        "user_id": target,
    }
    db.commit()
    return {name: str(record.id) for name, record in made.items()} | {
        "organization_id": str(hq.organization_id),
        "integration_type": integration.integration_type,
        "decision": "publish",
        "file_format": "csv",
    }


def secrets_of_headquarters(db, records: Records) -> set[str]:
    """Ids and a name that must not appear in any answer to outsiders."""
    ids = {value for name, value in records.items() if name.endswith("_id") and name != "organization_id"}
    return ids | {str(asset_id) for asset_id in db.scalars(select(Asset.id))} | {"HQ Core Switch"}


def signed_in(app, sessions, user: User) -> TestClient:
    client = TestClient(app, cookies={"taw_session": sessions.create(user.id)})
    client.headers["X-CSRF-Token"] = client.get(f"{API}/auth/me").json()["csrf_token"]
    return client


def code_of(response) -> str | None:
    if response.status_code < 400:
        return None
    return response.json()["error"]["code"]


# --- Tests -------------------------------------------------------------------


@pytest.mark.integration
@pytest.mark.parametrize("role", [*DEFAULT_ROLES, "no_access"])
def test_every_endpoint_for_every_role(login, analyzed, role):
    records = make_records(analyzed, person(analyzed, role))
    client = login(role)
    problems = []
    for endpoint in ENDPOINTS:
        response = endpoint.send(client, records)
        result = f"{endpoint.key}: {response.status_code} {code_of(response)}"
        if endpoint.permitted(role):
            # A conflict with an earlier request of this test (409, 422, 429) still proves the permission.
            refused = response.status_code in (401, 403, 404) or response.status_code >= 500
            if refused or code_of(response) == "validation_error":
                problems.append(f"should be permitted: {result}")
        elif response.status_code not in (403, 404):
            problems.append(f"should be refused: {result}")
    assert not problems, "\n".join(problems)


@pytest.mark.integration
def test_every_endpoint_needs_a_session(login, analyzed):
    records = make_records(analyzed, person(analyzed, "administrator"))
    client = TestClient(login("administrator").app)
    for endpoint in ENDPOINTS:
        assert endpoint.send(client, records).status_code == 401, endpoint.key
    assert client.post(f"{API}/auth/logout").status_code == 401


@pytest.mark.integration
def test_every_change_needs_the_request_token(login, analyzed):
    """Protects against requests that another website sends in the name of the user."""
    records = make_records(analyzed, person(analyzed, "administrator"))
    client = login("administrator")
    for token in (None, "wrong"):
        client.headers.pop("X-CSRF-Token", None)
        if token:
            client.headers["X-CSRF-Token"] = token
        for endpoint in CHANGES:
            response = endpoint.send(client, records)
            assert (response.status_code, code_of(response)) == (403, "csrf_failed"), endpoint.key
        assert client.post(f"{API}/auth/logout").status_code == 403


@pytest.mark.integration
def test_all_permissions_at_another_site_are_not_enough(login, sessions, analyzed):
    records = make_records(analyzed, person(analyzed, "administrator"))
    role = identity.create_role(
        analyzed,
        person(analyzed, "administrator"),
        code="branch_everything",
        name="Everything at the branch",
        description=None,
        permissions=sorted(ALL_PERMISSIONS - RESTRICTED_PERMISSIONS),
    )
    user = person(analyzed, "no_access")
    # The records above were made in this person's name, which must not help either.
    analyzed.add(RoleAssignment(user_id=user.id, role_id=role.id, site_id=site(analyzed, "BR01").id))
    analyzed.commit()
    hidden = secrets_of_headquarters(analyzed, records)
    client = signed_in(login("administrator").app, sessions, user)
    for endpoint in ENDPOINTS:
        response = endpoint.send(client, records)
        if endpoint.scope == LIST:
            assert response.status_code < 300, f"{endpoint.key}: {response.text}"
        else:
            assert response.status_code in (403, 404), f"{endpoint.key}: {response.text}"
        assert not [value for value in hidden if value in response.text], endpoint.key


@pytest.mark.integration
def test_administrators_of_another_organization_see_nothing(login, sessions, analyzed):
    records = make_records(analyzed, person(analyzed, "administrator"))
    other = Organization(code="OTHER", name="Other organization")
    analyzed.add(other)
    analyzed.flush()
    identity.sync_reference_data(analyzed, other)
    stranger = User(
        organization_id=other.id,
        identity_issuer=DEV_ISSUER,
        identity_subject="other_administrator",
        email="other@example.test",
    )
    analyzed.add(stranger)
    analyzed.flush()
    role = analyzed.scalars(
        select(Role).where(Role.organization_id == other.id, Role.code == "administrator")
    ).one()
    analyzed.add(RoleAssignment(user_id=stranger.id, role_id=role.id, site_id=None))
    analyzed.commit()
    hidden = secrets_of_headquarters(analyzed, records) | {records["organization_id"]}
    client = signed_in(login("administrator").app, sessions, stranger)
    for endpoint in ENDPOINTS:
        response = endpoint.send(client, records)
        if endpoint.scope in (SITE, OWN) or "{" in endpoint.path:
            assert response.status_code == 404, f"{endpoint.key}: {response.text}"
        else:
            assert response.status_code < 300, f"{endpoint.key}: {response.text}"
        assert not [value for value in hidden if value in response.text], endpoint.key


@pytest.mark.integration
def test_deactivated_people_lose_access_at_once(login, analyzed):
    client = login("auditor")
    assert client.get(f"{API}/assets").status_code == 200
    person(analyzed, "auditor").is_active = False
    analyzed.commit()
    assert client.get(f"{API}/assets").status_code == 401
