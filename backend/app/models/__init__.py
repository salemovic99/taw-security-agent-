"""Importing this package registers all 46 tables on Base.metadata."""

from app.models import (  # noqa: F401
    ai,
    findings,
    identity,
    integrations,
    network,
    operations,
    policies,
    remediation,
    vulnerabilities,
)
