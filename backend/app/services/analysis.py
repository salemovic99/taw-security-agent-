"""The regular security analysis of a site: advisories, policies, then risk."""

from datetime import datetime
from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.domain.lifecycle import CLOSED
from app.models.findings import SecurityFinding
from app.models.identity import Site
from app.services import risk
from app.services.evaluations import evaluate_site
from app.services.vulnerabilities import correlate_site


def lock_site(db: Session, site_id: UUID) -> None:
    """The same lock as synchronization, so an analysis never sees half of an import."""
    db.execute(select(func.pg_advisory_xact_lock(func.hashtextextended(str(site_id), 0))))


def analyze_site(db: Session, site_id: UUID, now: datetime) -> dict[str, int]:
    """Safe to repeat. The caller commits."""
    lock_site(db, site_id)
    organization_id = db.scalar(select(Site.organization_id).where(Site.id == site_id, Site.status == "active"))
    if organization_id is None:
        return {}
    affected = correlate_site(db, site_id, now)
    counts = evaluate_site(db, site_id, now)
    open_findings = db.scalars(
        select(SecurityFinding).where(
            SecurityFinding.site_id == site_id, SecurityFinding.status.not_in(CLOSED)
        )
    ).all()
    for finding in open_findings:
        risk.assess(db, finding, organization_id, now)
    return dict(counts) | {"affected": affected, "open_findings": len(open_findings)}
