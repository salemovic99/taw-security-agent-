"""Risk assessments and risk exceptions. Functions flush but never commit."""

from dataclasses import asdict, replace
from datetime import datetime, timedelta
from decimal import Decimal
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.core.errors import AppError
from app.domain.lifecycle import CAN_BE_ACCEPTED
from app.domain.risk import (
    SEVERITY,
    THRESHOLDS,
    WEIGHTS,
    Factors,
    calculate,
    exposure,
    level_for,
    share_of_failed_controls,
)
from app.models.findings import RiskAssessment, RiskException, RiskScoringVersion, SecurityFinding
from app.models.identity import Site, User
from app.models.integrations import SecurityEvent
from app.models.network import Asset, NetworkZone
from app.models.vulnerabilities import VulnerabilityAdvisory, VulnerabilityMatch
from app.services import audit, findings
from app.services.evaluations import control_results

# Events older than this say little about a current threat.
THREAT_WINDOW = timedelta(days=30)
MAX_EXCEPTION = timedelta(days=365)
# Factors that an analyst may set.
REVIEWABLE = ("network_exposure", "threat_relevance", "missing_controls")


def scoring_version(db: Session, organization_id: UUID) -> RiskScoringVersion:
    """The active version. The specified weights become version 1 on first use."""
    active = (
        select(RiskScoringVersion)
        .where(RiskScoringVersion.organization_id == organization_id, RiskScoringVersion.status == "active")
        .order_by(RiskScoringVersion.version.desc())
        .limit(1)
    )
    version = db.scalar(active)
    if version is None:
        db.execute(
            insert(RiskScoringVersion)
            .values(
                organization_id=organization_id,
                version=1,
                name="Default weights",
                factor_weights=WEIGHTS,
                severity_thresholds=THRESHOLDS,
                status="active",
            )
            .on_conflict_do_nothing(index_elements=["organization_id", "version"])
        )
        version = db.scalars(active).one()
    return version


def _derive(db: Session, finding: SecurityFinding, now: datetime) -> Factors:
    severity = SEVERITY[finding.severity]
    if finding.vulnerability_match_id:
        cvss = db.scalar(
            select(VulnerabilityAdvisory.cvss_score)
            .join(VulnerabilityMatch, VulnerabilityMatch.advisory_id == VulnerabilityAdvisory.id)
            .where(VulnerabilityMatch.id == finding.vulnerability_match_id)
        )
        severity = round(cvss * 10) if cvss is not None else severity
    if finding.asset_id is None:
        return Factors(technical_severity=severity)
    asset, zone_type = (
        db.execute(
            select(Asset, NetworkZone.zone_type)
            .outerjoin(NetworkZone, NetworkZone.id == Asset.zone_id)
            .where(Asset.id == finding.asset_id)
        )
        .tuples()
        .one()
    )
    # No event is not proof that there is no threat, so the factor is then unknown.
    events = db.scalars(
        select(SecurityEvent.severity).where(
            SecurityEvent.asset_id == asset.id, SecurityEvent.observed_at >= now - THREAT_WINDOW
        )
    ).all()
    return Factors(
        technical_severity=severity,
        asset_criticality=asset.criticality,
        network_exposure=exposure(asset.asset_type, zone_type),
        threat_relevance=max((SEVERITY[e] for e in events if e in SEVERITY), default=None),
        missing_controls=share_of_failed_controls(*control_results(db, asset.id)),
    )


def _latest(db: Session, finding_id: UUID, *, reviewed: bool = False) -> RiskAssessment | None:
    query = select(RiskAssessment).where(RiskAssessment.finding_id == finding_id)
    if reviewed:
        query = query.where(RiskAssessment.reviewed_by.is_not(None))
    return db.scalar(query.order_by(RiskAssessment.assessed_at.desc(), RiskAssessment.id).limit(1))


def _build(
    finding: SecurityFinding, version: RiskScoringVersion, factors: Factors, adjusted: Decimal | None
) -> RiskAssessment:
    score = calculate(factors, version.factor_weights, version.severity_thresholds)
    confidence = finding.confidence if not score.is_provisional else "medium" if score.coverage >= 60 else "low"
    return RiskAssessment(
        finding_id=finding.id,
        scoring_version_id=version.id,
        **asdict(factors),
        calculated_score=score.value,
        adjusted_score=adjusted,
        confidence=confidence,
        evidence_coverage=score.coverage,
        risk_level=score.level if adjusted is None else level_for(adjusted, version.severity_thresholds),
        is_provisional=score.is_provisional,
    )


_COMPARED = (
    "scoring_version_id",
    "technical_severity",
    "asset_criticality",
    *REVIEWABLE,
    "calculated_score",
    "adjusted_score",
    "confidence",
    "risk_level",
)


def assess(db: Session, finding: SecurityFinding, organization_id: UUID, now: datetime) -> RiskAssessment:
    """Calculate again. A new row is stored only when something changed.

    Values set by an analyst stay until the next review. The adjusted score stays
    only as long as the calculated score is the one the analyst saw.
    """
    factors, adjusted = _derive(db, finding, now), None
    review = _latest(db, finding.id, reviewed=True)
    if review:
        kept = {name: getattr(review, name) for name in REVIEWABLE if getattr(review, name) is not None}
        factors = replace(factors, **kept)
        adjusted = review.adjusted_score
    version = scoring_version(db, organization_id)
    assessment = _build(finding, version, factors, adjusted)
    if review and adjusted is not None and assessment.calculated_score != review.calculated_score:
        assessment = _build(finding, version, factors, None)
    latest = _latest(db, finding.id)
    if latest and all(getattr(latest, name) == getattr(assessment, name) for name in _COMPARED):
        return latest
    assessment.assessed_at = now
    assessment.justification = "Calculated automatically."
    db.add(assessment)
    db.flush()
    return assessment


def review(
    db: Session,
    actor: User,
    finding: SecurityFinding,
    *,
    values: dict[str, int | None],
    adjusted_score: Decimal | None,
    justification: str,
    now: datetime,
) -> RiskAssessment:
    given = {name: value for name, value in values.items() if value is not None}
    version = scoring_version(db, actor.organization_id)
    assessment = _build(finding, version, replace(_derive(db, finding, now), **given), adjusted_score)
    if assessment.is_provisional and adjusted_score is not None and assessment.risk_level == "low":
        raise AppError(422, "provisional_low", "A risk cannot be rated low while evidence is missing.")
    assessment.justification = justification
    assessment.reviewed_by = actor.id
    assessment.assessed_at = now
    db.add(assessment)
    db.flush()
    audit.record(
        db,
        organization_id=actor.organization_id,
        site_id=finding.site_id,
        actor_id=actor.id,
        action="risk.assessed",
        resource_type="finding",
        resource_id=finding.id,
        new=given | {"adjusted_score": adjusted_score, "risk_level": assessment.risk_level},
    )
    return assessment


# --- Exceptions --------------------------------------------------------------


def _record(db: Session, actor: User, exception: RiskException, finding: SecurityFinding, action: str) -> None:
    audit.record(
        db,
        organization_id=actor.organization_id,
        site_id=finding.site_id,
        actor_id=actor.id,
        action=f"risk_exception.{action}",
        resource_type="risk_exception",
        resource_id=exception.id,
        new={"finding_id": finding.id, "expires_at": exception.expires_at},
    )


def _check_acceptable(finding: SecurityFinding) -> None:
    if finding.status not in CAN_BE_ACCEPTED:
        raise AppError(409, "not_acceptable", "Only the risk of a confirmed, unsolved finding can be accepted.")


def request_exception(
    db: Session,
    actor: User,
    finding: SecurityFinding,
    *,
    justification: str,
    compensating_controls: str | None,
    expires_at: datetime,
    now: datetime,
) -> RiskException:
    _check_acceptable(finding)
    if not now < expires_at <= now + MAX_EXCEPTION:
        raise AppError(422, "invalid_expiry", "The exception must end within one year.")
    if db.scalar(
        select(RiskException.id)
        .where(RiskException.finding_id == finding.id, RiskException.status.in_(("requested", "approved")))
        .limit(1)
    ):
        raise AppError(409, "exception_exists", "This finding already has an open exception.")
    exception = RiskException(
        finding_id=finding.id,
        requested_by=actor.id,
        justification=justification,
        compensating_controls=compensating_controls,
        expires_at=expires_at,
    )
    db.add(exception)
    db.flush()
    _record(db, actor, exception, finding, "requested")
    return exception


def decide_exception(
    db: Session,
    actor: User,
    exception: RiskException,
    finding: SecurityFinding,
    decision: str,
    reason: str,
    now: datetime,
) -> RiskException:
    """decision: approved, rejected or revoked."""
    if exception.status != ("approved" if decision == "revoked" else "requested"):
        raise AppError(409, "already_decided", "This is not possible in the current status of the exception.")
    if decision != "revoked" and exception.requested_by == actor.id:
        raise AppError(409, "own_request", "Somebody else must decide about your request.")
    if decision == "approved":
        _check_acceptable(finding)
        if exception.expires_at <= now:
            raise AppError(409, "expired", "The requested period is over.")
        exception.starts_at = exception.approved_at = now
        exception.approved_by = actor.id
        findings.set_status(
            db, finding, "risk_accepted", action="risk_accepted", now=now, actor_id=actor.id, reason=reason
        )
    elif decision == "revoked" and finding.status == "risk_accepted":
        findings.set_status(
            db, finding, "reopened", action="exception_revoked", now=now, actor_id=actor.id, reason=reason
        )
    exception.status = decision
    db.flush()
    _record(db, actor, exception, finding, decision)
    return exception


def expire_exceptions(db: Session, now: datetime, limit: int = 500) -> int:
    rows = (
        db.execute(
            select(RiskException, SecurityFinding, Site.organization_id)
            .join(SecurityFinding, SecurityFinding.id == RiskException.finding_id)
            .join(Site, Site.id == SecurityFinding.site_id)
            .where(RiskException.status.in_(("requested", "approved")), RiskException.expires_at <= now)
            .limit(limit)
            .with_for_update(of=[RiskException, SecurityFinding], skip_locked=True)
        )
        .tuples()
        .all()
    )
    for exception, finding, organization_id in rows:
        exception.status = "expired"
        if finding.status == "risk_accepted":
            findings.set_status(
                db, finding, "reopened", action="exception_expired", now=now, reason="The risk exception expired."
            )
        audit.record(
            db,
            organization_id=organization_id,
            site_id=finding.site_id,
            action="risk_exception.expired",
            resource_type="risk_exception",
            resource_id=exception.id,
        )
    db.flush()
    return len(rows)
