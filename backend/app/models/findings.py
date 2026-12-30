"""Module F: findings and risk management (tables 26-32)."""

import uuid
from datetime import datetime

from sqlalchemy import CheckConstraint, UniqueConstraint, func, text
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import (
    CONFIDENCES,
    FINDING_STATUSES,
    RISK_LEVELS,
    SEVERITIES,
    Base,
    Created,
    Identified,
    Json,
    Timestamps,
    actor,
    between,
    fk,
    flag,
    idx,
    one_of,
    percent,
    same_site,
    smallint,
    str20,
    str30,
    str50,
    str100,
    str128,
    str255,
)


class SecurityFinding(Identified, Timestamps, Base):
    __tablename__ = "security_findings"
    __table_args__ = (
        UniqueConstraint("site_id", "fingerprint"),
        same_site("asset_id", "assets"),
        idx("security_findings", "site_id", "status", "severity"),
        one_of("severity", SEVERITIES),
        one_of("confidence", CONFIDENCES),
        one_of("status", FINDING_STATUSES),
    )

    site_id: Mapped[uuid.UUID] = fk("sites", index=False)
    asset_id: Mapped[uuid.UUID | None] = mapped_column(index=True)
    policy_version_id: Mapped[uuid.UUID | None] = fk("policy_versions")
    vulnerability_match_id: Mapped[uuid.UUID | None] = fk("vulnerability_matches")
    fingerprint: Mapped[str128]
    finding_code: Mapped[str50] = mapped_column(unique=True)
    title: Mapped[str255]
    description: Mapped[str | None]
    category: Mapped[str50 | None]
    severity: Mapped[str20]
    confidence: Mapped[str20 | None]
    status: Mapped[str30] = mapped_column(default="new", server_default="new")
    source_type: Mapped[str50 | None]
    owner_id: Mapped[uuid.UUID | None] = fk("users")
    occurrence_count: Mapped[int] = mapped_column(default=1, server_default=text("1"))
    first_seen_at: Mapped[datetime | None]
    last_seen_at: Mapped[datetime | None]
    due_at: Mapped[datetime | None]
    resolved_at: Mapped[datetime | None]


class FindingEvidence(Identified, Base):
    __tablename__ = "finding_evidence"
    __table_args__ = (UniqueConstraint("finding_id", "evidence_id"),)

    finding_id: Mapped[uuid.UUID] = fk("security_findings", index=False)
    evidence_id: Mapped[uuid.UUID] = fk("evidence")
    evaluation_id: Mapped[uuid.UUID | None] = fk("security_evaluations", index=False)
    relationship_type: Mapped[str30 | None]
    added_at: Mapped[datetime] = mapped_column(server_default=func.now())


class FindingHistory(Identified, Base):
    """Append-only (database trigger)."""

    __tablename__ = "finding_history"
    __table_args__ = (idx("finding_history", "finding_id", "changed_at"),)

    finding_id: Mapped[uuid.UUID] = fk("security_findings", index=False)
    actor_id: Mapped[uuid.UUID | None] = actor()
    previous_status: Mapped[str30 | None]
    new_status: Mapped[str30 | None]
    action: Mapped[str50 | None]
    reason: Mapped[str | None]
    changed_at: Mapped[datetime] = mapped_column(server_default=func.now())


class FindingComment(Identified, Timestamps, Base):
    __tablename__ = "finding_comments"

    finding_id: Mapped[uuid.UUID] = fk("security_findings")
    user_id: Mapped[uuid.UUID] = actor()
    comment: Mapped[str]


class RiskScoringVersion(Identified, Created, Base):
    __tablename__ = "risk_scoring_versions"
    __table_args__ = (UniqueConstraint("organization_id", "version"),)

    organization_id: Mapped[uuid.UUID] = fk("organizations", index=False)
    version: Mapped[int]
    name: Mapped[str100 | None]
    factor_weights: Mapped[Json]
    severity_thresholds: Mapped[Json]
    status: Mapped[str30 | None]
    approved_by: Mapped[uuid.UUID | None] = actor()
    effective_at: Mapped[datetime | None]


class RiskAssessment(Identified, Base):
    """A factor is NULL when its evidence is missing; the assessment is then provisional."""

    __tablename__ = "risk_assessments"
    __table_args__ = (
        idx("risk_assessments", "finding_id", "assessed_at"),
        between("technical_severity", 0, 100),
        between("asset_criticality", 0, 100),
        between("network_exposure", 0, 100),
        between("threat_relevance", 0, 100),
        between("missing_controls", 0, 100),
        between("calculated_score", 0, 100),
        between("adjusted_score", 0, 100),
        between("evidence_coverage", 0, 100),
        one_of("confidence", CONFIDENCES),
        one_of("risk_level", RISK_LEVELS),
        CheckConstraint(
            "is_provisional OR (technical_severity IS NOT NULL AND asset_criticality IS NOT NULL "
            "AND network_exposure IS NOT NULL AND threat_relevance IS NOT NULL "
            "AND missing_controls IS NOT NULL AND calculated_score IS NOT NULL)",
            name="complete_or_provisional",
        ),
    )

    finding_id: Mapped[uuid.UUID] = fk("security_findings", index=False)
    scoring_version_id: Mapped[uuid.UUID] = fk("risk_scoring_versions")
    technical_severity: Mapped[smallint | None]
    asset_criticality: Mapped[smallint | None]
    network_exposure: Mapped[smallint | None]
    threat_relevance: Mapped[smallint | None]
    missing_controls: Mapped[smallint | None]
    calculated_score: Mapped[percent | None]
    adjusted_score: Mapped[percent | None]
    confidence: Mapped[str20 | None]
    evidence_coverage: Mapped[percent | None]
    risk_level: Mapped[str20 | None]
    is_provisional: Mapped[bool] = flag(True)
    justification: Mapped[str | None]
    reviewed_by: Mapped[uuid.UUID | None] = actor()
    assessed_at: Mapped[datetime] = mapped_column(server_default=func.now())


class RiskException(Identified, Timestamps, Base):
    __tablename__ = "risk_exceptions"
    __table_args__ = (
        idx("risk_exceptions", "status", "expires_at"),
        CheckConstraint("expires_at > starts_at", name="period"),
        CheckConstraint("approved_by <> requested_by", name="separate_approver"),
        one_of("status", ("requested", "approved", "rejected", "expired", "revoked")),
    )

    finding_id: Mapped[uuid.UUID] = fk("security_findings")
    requested_by: Mapped[uuid.UUID] = actor()
    approved_by: Mapped[uuid.UUID | None] = actor()
    justification: Mapped[str]
    compensating_controls: Mapped[str | None]
    status: Mapped[str30] = mapped_column(default="requested", server_default="requested")
    starts_at: Mapped[datetime | None]
    expires_at: Mapped[datetime]
    approved_at: Mapped[datetime | None]
