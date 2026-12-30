"""Permission catalogue and default roles.

Permissions for later phases are defined now so that role design can be
reviewed as a whole. They have no effect until their module exists.
"""

from dataclasses import dataclass

MODULES: dict[str, tuple[str, ...]] = {
    "organizations": ("read", "manage"),
    "sites": ("read", "manage"),
    "users": ("read", "manage"),
    "roles": ("read", "manage"),
    "role_assignments": ("manage",),
    "assets": ("read", "manage"),
    "network_zones": ("read", "manage"),
    "topology": ("read", "manage"),
    "evidence": ("read", "submit"),
    "integrations": ("read", "manage", "sync"),
    "security_events": ("read",),
    "compliance": ("read",),
    "policies": ("read", "manage", "approve"),
    "evaluations": ("read", "run"),
    "vulnerabilities": ("read", "review"),
    "findings": ("read", "comment", "triage", "validate"),
    "risk": ("read", "assess", "configure"),
    "risk_exceptions": ("read", "request", "approve"),
    "remediation": ("read", "work", "manage", "verify"),
    "ai": ("use", "review"),
    "knowledge": ("read", "manage", "approve"),
    "reports": ("read", "generate"),
    "notifications": ("read", "manage"),
    "audit_logs": ("read",),
}

ALL_PERMISSIONS = frozenset(f"{module}:{action}" for module, actions in MODULES.items() for action in actions)

# These could be used to gain any other permission, so custom roles cannot contain them.
RESTRICTED_PERMISSIONS = frozenset({"users:manage", "roles:manage", "role_assignments:manage"})

ADMINISTRATOR = "administrator"


@dataclass(frozen=True)
class RoleDefinition:
    name: str
    description: str
    permissions: frozenset[str]
    organization_wide: bool = False


def _read(*excluded: str) -> frozenset[str]:
    return frozenset(p for p in ALL_PERMISSIONS if p.endswith(":read")) - frozenset(excluded)


_IDENTITY_READS = ("users:read", "roles:read", "audit_logs:read")

DEFAULT_ROLES: dict[str, RoleDefinition] = {
    ADMINISTRATOR: RoleDefinition(
        "Administrator",
        "Manages the platform. Cannot approve risk exceptions (separation of duties).",
        ALL_PERMISSIONS - {"risk_exceptions:approve"},
        organization_wide=True,
    ),
    "security_analyst": RoleDefinition(
        "Security Analyst",
        "Investigates findings and prepares policies, risk assessments and reports.",
        _read(*_IDENTITY_READS)
        | {
            "evidence:submit",
            "policies:manage",
            "evaluations:run",
            "vulnerabilities:review",
            "findings:comment",
            "findings:triage",
            "findings:validate",
            "risk:assess",
            "risk_exceptions:request",
            "remediation:manage",
            "remediation:verify",
            "ai:use",
            "ai:review",
            "knowledge:manage",
            "reports:generate",
        },
    ),
    "it_technician": RoleDefinition(
        "IT Technician",
        "Maintains the inventory and carries out assigned remediation tasks.",
        _read(*_IDENTITY_READS, "risk_exceptions:read")
        | {
            "assets:manage",
            "network_zones:manage",
            "topology:manage",
            "evidence:submit",
            "findings:comment",
            "remediation:work",
            "ai:use",
        },
    ),
    "it_manager": RoleDefinition(
        "IT Manager",
        "Approves policies, plans remediation and requests risk exceptions.",
        _read("audit_logs:read")
        | {
            "policies:approve",
            "findings:comment",
            "findings:triage",
            "risk_exceptions:request",
            "remediation:manage",
            "remediation:verify",
            "ai:use",
            "ai:review",
            "knowledge:approve",
            "reports:generate",
        },
        organization_wide=True,
    ),
    "risk_approver": RoleDefinition(
        "Risk Approver",
        "Approves or rejects risk exceptions requested by others.",
        frozenset(
            {
                "sites:read",
                "assets:read",
                "evidence:read",
                "findings:read",
                "findings:comment",
                "risk:read",
                "risk_exceptions:read",
                "risk_exceptions:approve",
                "remediation:read",
                "reports:read",
                "notifications:read",
            }
        ),
        organization_wide=True,
    ),
    "auditor": RoleDefinition(
        "Auditor",
        "Reads everything, including audit logs. Changes nothing.",
        _read(),
        organization_wide=True,
    ),
    "management_viewer": RoleDefinition(
        "Management Viewer",
        "Reads summaries, risks and reports.",
        frozenset(
            {
                "sites:read",
                "findings:read",
                "risk:read",
                "risk_exceptions:read",
                "remediation:read",
                "reports:read",
                "notifications:read",
            }
        ),
        organization_wide=True,
    ),
}


def may_be_organization_wide(role_code: str, is_system_role: bool) -> bool:
    """Only these built-in roles may be granted without a site."""
    definition = DEFAULT_ROLES.get(role_code)
    return bool(is_system_role and definition and definition.organization_wide)
