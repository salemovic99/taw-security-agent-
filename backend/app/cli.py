"""Operator commands: python -m app.cli <command>"""

import argparse
import json
import sys
from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import dev_checks
from app.api.deps import DEV_ISSUER
from app.core.config import get_settings
from app.core.errors import AppError
from app.db.session import get_sessionmaker
from app.domain.permissions import ADMINISTRATOR, DEFAULT_ROLES
from app.integrations.registry import ADAPTERS
from app.models.ai import KnowledgeDocument
from app.models.identity import Organization, Role, RoleAssignment, Site, User
from app.models.integrations import Integration
from app.models.network import NetworkZone
from app.models.policies import PolicyVersion, SecurityPolicy
from app.services import audit, identity, knowledge
from app.services.ai_model import get_language_model


def init_org(db: Session, name: str, site_code: str, site_name: str) -> Organization:
    """Create the organization, its first site and the built-in roles. Safe to repeat."""
    code = get_settings().organization_code
    organization = db.scalar(select(Organization).where(Organization.code == code))
    if organization is None:
        organization = Organization(code=code, name=name)
        db.add(organization)
        db.flush()
        audit.record(
            db,
            organization_id=organization.id,
            action="organization.created",
            resource_type="organization",
            resource_id=organization.id,
        )
    site = db.scalar(select(Site).where(Site.organization_id == organization.id, Site.code == site_code))
    if site is None:
        db.add(Site(organization_id=organization.id, code=site_code, name=site_name, site_type="headquarters"))
    identity.sync_reference_data(db, organization)
    return organization


def grant_admin(db: Session, user_id: UUID) -> None:
    """Create the first administrator. After that, administrators use the application."""
    organization = identity.get_organization(db, get_settings().organization_code)
    role = db.scalar(select(Role).where(Role.organization_id == organization.id, Role.code == ADMINISTRATOR))
    if role is None:
        raise AppError(503, "not_initialized", "Run the init-org command first.")
    identity.grant_role(
        db, organization.id, actor_id=None, user_id=user_id, role_id=role.id, site_id=None
    )


def seed_dev(db: Session) -> None:
    """Synthetic users, one per built-in role plus one without access."""
    settings = get_settings()
    if settings.app_env == "production" or settings.auth_mode != "dev":
        raise AppError(409, "not_development", "Synthetic data is only available with AUTH_MODE=dev.")
    organization = init_org(db, "Tawabel (synthetic)", "HQ", "Headquarters (synthetic)")
    db.flush()
    hq = db.scalars(select(Site).where(Site.organization_id == organization.id, Site.code == "HQ")).one()
    if not db.scalar(select(Site.id).where(Site.organization_id == organization.id, Site.code == "BR01")):
        db.add(
            Site(
                organization_id=organization.id,
                code="BR01",
                name="Branch 01 (synthetic)",
                site_type="restaurant",
            )
        )
    roles = {r.code: r for r in db.scalars(select(Role).where(Role.organization_id == organization.id))}

    people = {code: definition.name for code, definition in DEFAULT_ROLES.items()} | {"no_access": "No Access"}
    for code, name in people.items():
        email = f"{code.replace('_', '.')}@example.test"
        if db.scalar(select(User.id).where(User.identity_issuer == DEV_ISSUER, User.identity_subject == code)):
            continue
        user = User(
            organization_id=organization.id,
            identity_issuer=DEV_ISSUER,
            identity_subject=code,
            email=email,
            display_name=f"Demo {name}",
        )
        db.add(user)
        db.flush()
        if role := roles.get(code):
            wide = DEFAULT_ROLES[code].organization_wide
            db.add(RoleAssignment(user_id=user.id, role_id=role.id, site_id=None if wide else hq.id))
    _seed_network(db, hq)
    _seed_policies(db, organization)
    _seed_knowledge(db, organization, hq)


def _seed_network(db: Session, site: Site) -> None:
    """Invented zones in a range reserved for documentation, and one mock integration of each type."""
    zones = [
        ("Management", "management", 10, 0, "restricted"),
        ("Corporate", "corporate", 20, 32, "trusted"),
        ("Voice", "voice", 30, 64, "restricted"),
        ("CCTV", "cctv", 40, 96, "restricted"),
        ("Servers", "server", 50, 128, "trusted"),
        ("Guest", "guest", 60, 160, "untrusted"),
        ("Wireless", "wireless", 70, 192, "trusted"),
    ]
    if not db.scalar(select(NetworkZone.id).where(NetworkZone.site_id == site.id).limit(1)):
        for name, zone_type, vlan, start, trust in zones:
            db.add(
                NetworkZone(
                    site_id=site.id,
                    name=name,
                    zone_type=zone_type,
                    vlan_id=vlan,
                    subnet=f"192.0.2.{start}/27",
                    gateway=f"192.0.2.{start + 1}",
                    trust_level=trust,
                    status="active",
                )
            )
    if not db.scalar(select(Integration.id).where(Integration.site_id == site.id).limit(1)):
        for adapter in ADAPTERS.values():
            db.add(
                Integration(
                    site_id=site.id,
                    name=f"{adapter.label} (mock)",
                    integration_type=adapter.type,
                    sync_interval_minutes=15,
                    is_enabled=True,
                )
            )
    db.flush()


def _seed_policies(db: Session, organization: Organization) -> None:
    """Example policies, published without the approval that real ones need."""
    if db.scalar(select(SecurityPolicy.id).where(SecurityPolicy.organization_id == organization.id).limit(1)):
        return
    computers = {"asset_types": ["laptop", "desktop"]}
    examples = [
        (
            "ENDPOINT-ENCRYPTION",
            "Computers must be encrypted",
            "endpoint",
            "high",
            {"check": "compliance", "field": "encryption_status", "allowed": ["enabled"]},
            computers,
        ),
        (
            "ENDPOINT-PROTECTION",
            "Malware protection must be active",
            "endpoint",
            "critical",
            {"check": "compliance", "field": "protection_status", "allowed": ["active"]},
            computers,
        ),
        (
            "NETWORK-NO-TELNET",
            "Telnet must be disabled on switches",
            "network",
            "high",
            {"check": "configuration", "must_contain": [], "must_not_contain": ["service telnet"]},
            {"asset_types": ["switch"]},
        ),
        (
            "SOFTWARE-DEMO-BROWSER",
            "Demo Browser must be version 130.0 or newer",
            "software",
            "medium",
            {"check": "software", "product": "Demo Browser", "minimum_version": "130.0"},
            computers,
        ),
    ]
    for code, name, category, severity, rule, scope in examples:
        policy = SecurityPolicy(
            organization_id=organization.id, code=code, name=name, category=category, status="active"
        )
        db.add(policy)
        db.flush()
        db.add(
            PolicyVersion(
                policy_id=policy.id,
                version=1,
                expected_state=rule,
                applicability=scope,
                default_severity=severity,
                change_summary="Synthetic example",
                status="published",
                published_at=datetime.now(UTC),
            )
        )
    db.flush()


def _seed_knowledge(db: Session, organization: Organization, site: Site) -> None:
    """Invented documents, approved without the second person that real ones need."""
    if db.scalar(select(KnowledgeDocument.id).where(KnowledgeDocument.organization_id == organization.id).limit(1)):
        return
    documents = [
        (
            None,
            "Switch management standard (synthetic)",
            "policy",
            "Switches are managed only through SSH version 2 or HTTPS. Telnet is not permitted, because it sends "
            "passwords without encryption.\n\nManagement access is possible only from the management zone.\n\n"
            "Before Telnet is disabled, check that SSH works. The IT Manager approves the change. Afterwards, import "
            "the configuration again to show that the setting is gone.",
        ),
        (
            None,
            "Endpoint encryption guideline (synthetic)",
            "guideline",
            "Every laptop and desktop computer needs full disk encryption.\n\nIf encryption is off, back up the data, "
            "enable encryption, and store the recovery key in the approved system. A device that cannot be encrypted "
            "within 14 days needs a risk exception.",
        ),
        (
            site.id,
            "Maintenance windows at headquarters (synthetic)",
            "procedure",
            "Network changes at headquarters take place on Tuesdays between 22:00 and 24:00. Urgent security changes "
            "need the approval of the IT Manager and may happen at any time.",
        ),
    ]
    for site_id, title, kind, text in documents:
        knowledge.add(
            db,
            organization.id,
            text,
            site_id=site_id,
            title=title,
            document_type=kind,
            classification="internal",
            version="1.0",
            status="approved",
        )


def export_openapi() -> None:
    from app.main import create_app

    json.dump(create_app().openapi(), sys.stdout, indent=2)


def main() -> None:
    parser = argparse.ArgumentParser(prog="python -m app.cli", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    init = commands.add_parser("init-org", help="create the organization, first site and built-in roles")
    init.add_argument("--name", required=True)
    init.add_argument("--site-code", required=True)
    init.add_argument("--site-name", required=True)
    commands.add_parser("sync-roles", help="update permissions and built-in roles after an upgrade")
    admin = commands.add_parser("grant-admin", help="make a user who has already signed in an administrator")
    admin.add_argument("--user-id", required=True, type=UUID)
    commands.add_parser("seed-dev", help="add synthetic users (development only)")
    load = commands.add_parser("seed-load", help="add a large synthetic site for the load test (development only)")
    load.add_argument("--assets", type=int, default=2000)
    commands.add_parser("check-ai", help="try every AI module with the real model (development only)")
    commands.add_parser("export-openapi", help="print the OpenAPI schema")
    args = parser.parse_args()

    if args.command == "export-openapi":
        export_openapi()
        return
    with get_sessionmaker()() as db:
        try:
            if args.command == "init-org":
                init_org(db, args.name, args.site_code, args.site_name)
            elif args.command == "sync-roles":
                identity.sync_reference_data(
                    db, identity.get_organization(db, get_settings().organization_code)
                )
            elif args.command == "grant-admin":
                grant_admin(db, args.user_id)
            elif args.command == "seed-dev":
                seed_dev(db)
            elif args.command == "seed-load":
                dev_checks.seed_load(db, get_settings(), args.assets, datetime.now(UTC))
            elif args.command == "check-ai":
                dev_checks.print_attempts(dev_checks.check_ai(db, get_settings(), get_language_model()))
        except AppError as exc:
            sys.exit(f"Error: {exc.message}")
        db.commit()
    print("Done.")


if __name__ == "__main__":
    main()
