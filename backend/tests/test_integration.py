"""Tests against a real PostgreSQL database."""

from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from sqlalchemy import CheckConstraint, select, text
from sqlalchemy.exc import DBAPIError, IntegrityError

from app.db.base import Base
from app.models.identity import Organization, Role, RoleAssignment, Site, User
from app.models.integrations import Evidence
from app.models.network import Asset, NetworkZone
from app.models.operations import AuditLog
from app.services import identity

pytestmark = pytest.mark.integration
API = "/api/v1"


def user_named(db, code: str) -> User:
    return db.scalars(select(User).where(User.identity_subject == code)).one()


def role_named(db, code: str) -> Role:
    return db.scalars(select(Role).where(Role.code == code)).one()


def site_named(db, code: str) -> Site:
    return db.scalars(select(Site).where(Site.code == code)).one()


# --- Schema ------------------------------------------------------------------


def test_migration_matches_models(engine):
    with engine.connect() as connection:
        assert compare_metadata(MigrationContext.configure(connection), Base.metadata) == []


def test_check_constraints_match_models(engine):
    """Alembic does not compare CHECK constraints, so their names are compared here."""
    expected = {
        str(constraint.name)
        for table in Base.metadata.tables.values()
        for constraint in table.constraints
        if isinstance(constraint, CheckConstraint)
    }
    with engine.connect() as connection:
        actual = set(
            connection.scalars(
                text(
                    "SELECT conname FROM pg_constraint "
                    "WHERE contype = 'c' AND connamespace = 'public'::regnamespace"
                )
            )
        )
    assert actual == expected


def test_audit_log_is_append_only(seeded):
    organization = seeded.scalars(select(Organization)).one()
    seeded.add(AuditLog(organization_id=organization.id, action="test"))
    seeded.commit()
    for statement in ("UPDATE audit_logs SET action = 'x'", "DELETE FROM audit_logs", "TRUNCATE audit_logs"):
        with pytest.raises(DBAPIError, match="append-only"), seeded.begin_nested():
            seeded.execute(text(statement))


def test_evidence_rules(seeded):
    site, person = site_named(seeded, "HQ"), user_named(seeded, "security_analyst")
    asset = Asset(site_id=site.id, display_name="Demo switch", asset_type="switch")
    evidence = Evidence(site_id=site.id, submitted_by=person.id, content_hash="a")
    expired = Evidence(
        site_id=site.id,
        submitted_by=person.id,
        content_hash="b",
        retention_until=datetime.now(UTC) - timedelta(days=1),
    )
    seeded.add_all([asset, evidence, expired])
    seeded.commit()

    evidence.asset_id = asset.id  # linking once is allowed
    seeded.commit()
    with pytest.raises(DBAPIError, match="append-only"), seeded.begin_nested():
        seeded.execute(text("UPDATE evidence SET content_hash = 'changed'"))
    with pytest.raises(DBAPIError, match="append-only"), seeded.begin_nested():
        seeded.execute(text("DELETE FROM evidence WHERE content_hash = 'a'"))
    seeded.execute(text("DELETE FROM evidence WHERE content_hash = 'b'"))

    with pytest.raises(IntegrityError), seeded.begin_nested():
        seeded.add(Evidence(site_id=site.id, content_hash="no provenance"))
        seeded.flush()


def test_asset_cannot_use_a_zone_of_another_site(seeded):
    zone = NetworkZone(site_id=site_named(seeded, "BR01").id, name="Demo zone")
    seeded.add(zone)
    seeded.commit()
    with pytest.raises(IntegrityError), seeded.begin_nested():
        seeded.add(
            Asset(site_id=site_named(seeded, "HQ").id, zone_id=zone.id, display_name="x", asset_type="switch")
        )
        seeded.flush()


# --- Authentication ----------------------------------------------------------


def test_requires_sign_in(login):
    client = login("auditor")
    client.cookies.clear()
    response = client.get(f"{API}/auth/me")
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "not_authenticated"
    assert response.json()["error"]["correlation_id"] == response.headers["X-Correlation-ID"]


def test_changes_require_the_csrf_token(login, seeded):
    client = login("administrator")
    target = user_named(seeded, "auditor").id
    del client.headers["X-CSRF-Token"]
    response = client.patch(f"{API}/users/{target}", json={"is_active": False})
    assert response.json()["error"]["code"] == "csrf_failed"


def test_logout_ends_the_session(login):
    client = login("auditor")
    cookie = client.cookies["taw_session"]
    assert client.post(f"{API}/auth/logout").status_code == 200
    client.cookies.set("taw_session", cookie)
    assert client.get(f"{API}/auth/me").status_code == 401


def test_deactivation_ends_access_at_once(login, seeded):
    admin, auditor = login("administrator"), login("auditor")
    target = user_named(seeded, "auditor").id
    assert admin.patch(f"{API}/users/{target}", json={"is_active": False}).status_code == 200
    assert auditor.get(f"{API}/auth/me").status_code == 401


# --- Authorization -----------------------------------------------------------


@pytest.mark.parametrize(
    ("role", "allowed"),
    [
        ("administrator", True),
        ("auditor", True),
        ("it_manager", True),
        ("security_analyst", False),
        ("it_technician", False),
        ("risk_approver", False),
        ("management_viewer", False),
        ("no_access", False),
    ],
)
def test_who_may_list_users(login, role, allowed):
    assert login(role).get(f"{API}/users").status_code == (200 if allowed else 403)


@pytest.mark.parametrize("role", ["auditor", "it_manager", "security_analyst", "no_access"])
def test_only_administrators_change_identity(login, seeded, role):
    client = login(role)
    target, role_id = user_named(seeded, "management_viewer").id, role_named(seeded, "auditor").id
    assert client.patch(f"{API}/users/{target}", json={"is_active": False}).status_code == 403
    assert client.post(f"{API}/users/{target}/role-assignments", json={"role_id": str(role_id)}).status_code == 403
    assert client.post(f"{API}/roles", json={"code": "custom", "name": "Custom"}).status_code == 403


def test_denied_access_is_audited(login, seeded):
    login("no_access").get(f"{API}/users")
    entry = seeded.scalars(select(AuditLog).where(AuditLog.action == "access.denied")).one()
    assert entry.new_values == {"permission": "users:read"}


def test_sites_are_limited_to_the_assignment(login):
    analyst = login("security_analyst").get(f"{API}/auth/me").json()
    assert [s["code"] for s in analyst["sites"]] == ["HQ"]
    assert analyst["organization_permissions"] == []
    auditor = login("auditor").get(f"{API}/auth/me").json()
    assert {s["code"] for s in auditor["sites"]} == {"HQ", "BR01"}
    assert login("no_access").get(f"{API}/auth/me").json()["sites"] == []


def test_other_organizations_are_invisible(login, seeded):
    other = Organization(code="OTHER", name="Other")
    seeded.add(other)
    seeded.flush()
    stranger = User(
        organization_id=other.id, identity_issuer="other", identity_subject="1", email="x@example.test"
    )
    foreign_site = Site(organization_id=other.id, code="X", name="X")
    seeded.add_all([stranger, foreign_site])
    seeded.commit()

    client = login("administrator")
    assert client.get(f"{API}/users/{stranger.id}").status_code == 404
    assert client.get(f"{API}/users", params={"q": "x@example.test"}).json()["total"] == 0
    response = client.post(
        f"{API}/users/{user_named(seeded, 'no_access').id}/role-assignments",
        json={"role_id": str(role_named(seeded, "it_technician").id), "site_id": str(foreign_site.id)},
    )
    assert response.status_code == 404


# --- Role management ---------------------------------------------------------


def grant(client, db, user: str, role: str, **extra):
    return client.post(
        f"{API}/users/{user_named(db, user).id}/role-assignments",
        json={"role_id": str(role_named(db, role).id)} | extra,
    )


def test_grant_and_revoke(login, seeded):
    admin = login("administrator")
    hq = str(site_named(seeded, "HQ").id)
    created = grant(admin, seeded, "no_access", "it_technician", site_id=hq)
    assert created.status_code == 201, created.text
    assert grant(admin, seeded, "no_access", "it_technician", site_id=hq).status_code == 409
    assert len(login("no_access").get(f"{API}/auth/me").json()["sites"]) == 1
    assert admin.delete(f"{API}/role-assignments/{created.json()['id']}").status_code == 204
    assert login("no_access").get(f"{API}/auth/me").json()["sites"] == []


def test_site_role_needs_a_site(login, seeded):
    response = grant(login("administrator"), seeded, "no_access", "security_analyst")
    assert response.json()["error"]["code"] == "site_required"


def test_duplicate_organization_wide_grant_is_rejected(login, seeded):
    assert grant(login("administrator"), seeded, "auditor", "auditor").status_code == 409


def test_administrator_cannot_grant_to_self(login, seeded):
    response = grant(login("administrator"), seeded, "administrator", "risk_approver")
    assert response.json()["error"]["code"] == "own_account"


def test_last_administrator_is_protected(login, seeded):
    admin = login("administrator")
    assignment = seeded.scalars(
        select(RoleAssignment).where(RoleAssignment.user_id == user_named(seeded, "administrator").id)
    ).one()
    response = admin.delete(f"{API}/role-assignments/{assignment.id}")
    assert response.json()["error"]["code"] == "last_administrator"

    # A temporary administrator is not a replacement; a permanent one is.
    soon = (datetime.now(UTC) + timedelta(hours=1)).isoformat()
    temporary = grant(admin, seeded, "auditor", "administrator", expires_at=soon)
    assert temporary.status_code == 201
    assert admin.delete(f"{API}/role-assignments/{assignment.id}").status_code == 409
    assert grant(admin, seeded, "it_manager", "administrator").status_code == 201
    assert admin.delete(f"{API}/role-assignments/{assignment.id}").status_code == 204


def test_expired_assignment_gives_no_access_and_is_closed(seeded):
    user = user_named(seeded, "no_access")
    past = datetime.now(UTC) - timedelta(minutes=1)
    seeded.add(RoleAssignment(user_id=user.id, role_id=role_named(seeded, "auditor").id, expires_at=past))
    seeded.commit()
    assert not identity.load_access(seeded, user).organization_wide
    assert identity.expire_assignments(seeded) == 1
    assert identity.expire_assignments(seeded) == 0


def test_custom_roles(login, seeded):
    admin = login("administrator")
    created = admin.post(
        f"{API}/roles", json={"code": "asset_reader", "name": "Asset reader", "permissions": ["assets:read"]}
    )
    assert created.status_code == 201, created.text
    url = f"{API}/roles/{created.json()['id']}/permissions"
    updated = admin.put(url, json={"permissions": ["assets:read", "topology:read"]})
    assert updated.json()["permissions"] == ["assets:read", "topology:read"]
    assert admin.put(url, json={"permissions": ["roles:manage"]}).json()["error"]["code"] == "restricted_permission"
    assert admin.put(url, json={"permissions": ["nope:nope"]}).json()["error"]["code"] == "unknown_permission"
    assert admin.post(f"{API}/roles", json={"code": "asset_reader", "name": "x"}).status_code == 409


def test_built_in_roles_are_fixed(login, seeded):
    url = f"{API}/roles/{role_named(seeded, 'auditor').id}/permissions"
    assert login("administrator").put(url, json={"permissions": []}).json()["error"]["code"] == "system_role"


def test_changes_are_audited(login, seeded):
    admin = login("administrator")
    target = user_named(seeded, "auditor")
    admin.patch(f"{API}/users/{target.id}", json={"is_active": False})
    entry = seeded.scalars(select(AuditLog).where(AuditLog.action == "user.deactivated")).one()
    assert entry.actor_id == user_named(seeded, "administrator").id
    assert entry.resource_id == target.id
    assert entry.previous_values == {"is_active": True}


def test_unknown_ids_and_bad_input(login):
    admin = login("administrator")
    assert admin.get(f"{API}/users/{uuid4()}").status_code == 404
    response = admin.get(f"{API}/users", params={"limit": 1000})
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "validation_error"
