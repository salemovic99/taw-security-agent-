"""Tests that need no database."""

import time
from uuid import uuid4

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from pydantic import ValidationError

import app.models  # noqa: F401
from app.api.auth import safe_next
from app.core.config import Settings
from app.db.base import Base
from app.domain.access import Access
from app.domain.permissions import (
    ADMINISTRATOR,
    ALL_PERMISSIONS,
    DEFAULT_ROLES,
    RESTRICTED_PERMISSIONS,
    may_be_organization_wide,
)
from app.services.audit import sanitize
from app.services.oidc import EntraClient, OidcError
from app.services.sessions import LoginFlow


def settings(**overrides) -> Settings:
    values = {
        "app_env": "production",
        "auth_mode": "entra",
        "public_url": "https://guardian.example.test",
        "db_password": "x",
        "redis_password": "x",
    }
    return Settings(**(values | overrides))


def test_all_46_tables_are_registered():
    assert len(Base.metadata.tables) == 46


class TestSettings:
    def test_production_rejects_development_login(self):
        with pytest.raises(ValidationError):
            settings(auth_mode="dev")

    def test_production_requires_https(self):
        with pytest.raises(ValidationError):
            settings(public_url="http://guardian.example.test")

    def test_web_process_requires_entra_settings(self):
        with pytest.raises(RuntimeError):
            settings().require_web_ready()

    def test_redis_password_is_escaped(self):
        assert ":p%40%2Fs@" in settings(redis_password="p@/s").redis_url(1)


class TestAccess:
    def test_site_grant_does_not_reach_other_sites_or_the_organization(self):
        here, elsewhere = uuid4(), uuid4()
        access = Access.from_grants([(here, "assets:read")])
        assert access.allows("assets:read", here)
        assert not access.allows("assets:read", elsewhere)
        assert not access.allows("assets:read")
        assert access.sites_for("assets:read") == {here}
        assert access.sites_for("assets:manage") == frozenset()

    def test_organization_grant_reaches_every_site(self):
        access = Access.from_grants([(None, "assets:read")])
        assert access.allows("assets:read", uuid4())
        assert access.sites_for("assets:read") is None


class TestRoles:
    def test_roles_use_known_permissions(self):
        for definition in DEFAULT_ROLES.values():
            assert definition.permissions <= ALL_PERMISSIONS

    def test_only_administrators_hold_restricted_permissions(self):
        for code, definition in DEFAULT_ROLES.items():
            assert bool(definition.permissions & RESTRICTED_PERMISSIONS) == (code == ADMINISTRATOR)

    def test_auditor_is_read_only(self):
        assert all(p.endswith(":read") for p in DEFAULT_ROLES["auditor"].permissions)

    def test_nobody_can_both_request_and_approve_an_exception(self):
        for definition in DEFAULT_ROLES.values():
            assert not {"risk_exceptions:request", "risk_exceptions:approve"} <= definition.permissions

    def test_custom_role_is_never_organization_wide(self):
        assert may_be_organization_wide("auditor", True)
        assert not may_be_organization_wide("auditor", False)
        assert not may_be_organization_wide("security_analyst", True)


def test_audit_values_are_redacted():
    cleaned = sanitize({"name": "x", "config": [{"api_key": "abc", "Password": "p"}], "id": uuid4()})
    assert cleaned["config"] == [{"api_key": "[redacted]", "Password": "[redacted]"}]
    assert cleaned["name"] == "x"
    assert isinstance(cleaned["id"], str)


@pytest.mark.parametrize(
    ("given", "expected"),
    [
        ("/users?q=a", "/users?q=a"),
        (None, "/"),
        ("https://evil.example", "/"),
        ("//evil.example", "/"),
        ("/\\evil.example", "/"),
        ("/a\r\nSet-Cookie: x", "/"),
    ],
)
def test_next_path_stays_on_this_site(given, expected):
    assert safe_next(given) == expected


class TestSessions:
    def test_round_trip_and_delete(self, sessions):
        user_id = uuid4()
        token = sessions.create(user_id)
        assert sessions.get(token).user_uuid == user_id
        sessions.delete(token)
        assert sessions.get(token) is None

    def test_absolute_lifetime(self, sessions, monkeypatch):
        token = sessions.create(uuid4())
        later = time.time() + 28801
        monkeypatch.setattr("app.services.sessions.time.time", lambda: later)
        assert sessions.get(token) is None

    def test_login_flow_is_single_use(self, sessions):
        flow = LoginFlow("nonce", "verifier", "binding", "/")
        sessions.save_flow("state", flow)
        assert sessions.take_flow("state") == flow
        assert sessions.take_flow("state") is None


class TestIdToken:
    tenant, client_id = str(uuid4()), str(uuid4())
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def verify(self, signing_key=None, **changes):
        client = EntraClient(
            settings(entra_tenant_id=self.tenant, entra_client_id=self.client_id, entra_client_secret="x")
        )
        now = int(time.time())
        claims = {
            "iss": f"https://login.microsoftonline.com/{self.tenant}/v2.0",
            "aud": self.client_id,
            "tid": self.tenant,
            "sub": "subject",
            "nonce": "nonce",
            "iat": now,
            "exp": now + 600,
        } | changes
        token = jwt.encode(claims, signing_key or self.key, algorithm="RS256")
        return client.verify_id_token(token, self.key.public_key(), "nonce")

    def test_valid_token(self):
        assert self.verify()["sub"] == "subject"

    @pytest.mark.parametrize(
        "changes",
        [
            {"aud": "another-app"},
            {"iss": "https://login.microsoftonline.com/another/v2.0"},
            {"tid": "another-tenant"},
            {"nonce": "replayed"},
            {"exp": 1},
        ],
    )
    def test_wrong_claims_are_rejected(self, changes):
        with pytest.raises(OidcError):
            self.verify(**changes)

    def test_wrong_signature_is_rejected(self):
        with pytest.raises(OidcError):
            self.verify(signing_key=rsa.generate_private_key(public_exponent=65537, key_size=2048))
