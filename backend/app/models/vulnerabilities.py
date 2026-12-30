"""Module E: vulnerability management (tables 24-25)."""

import uuid
from datetime import datetime

from sqlalchemy import UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import (
    CONFIDENCES,
    MATCH_STATUSES,
    SEVERITIES,
    Base,
    Identified,
    JsonList,
    actor,
    between,
    cvss,
    fk,
    one_of,
    str20,
    str30,
    str100,
    str150,
    str255,
)


class VulnerabilityAdvisory(Identified, Base):
    __tablename__ = "vulnerability_advisories"
    __table_args__ = (
        UniqueConstraint("source", "advisory_identifier"),
        between("cvss_score", 0, 10),
        one_of("severity", SEVERITIES),
    )

    advisory_identifier: Mapped[str100]
    source: Mapped[str100]
    title: Mapped[str255 | None]
    description: Mapped[str | None]
    vendor: Mapped[str150 | None]
    product: Mapped[str150 | None]
    affected_versions: Mapped[JsonList | None]
    severity: Mapped[str20 | None]
    cvss_score: Mapped[cvss | None]
    reference_url: Mapped[str | None]
    remediation_summary: Mapped[str | None]
    # Both dates are the publisher's, so neither is set automatically.
    published_at: Mapped[datetime | None]
    updated_at: Mapped[datetime | None]


class VulnerabilityMatch(Identified, Base):
    __tablename__ = "vulnerability_matches"
    __table_args__ = (one_of("match_status", MATCH_STATUSES), one_of("confidence", CONFIDENCES))

    advisory_id: Mapped[uuid.UUID] = fk("vulnerability_advisories")
    asset_id: Mapped[uuid.UUID] = fk("assets")
    # A scanner can confirm a vulnerability without naming an installed product.
    software_inventory_id: Mapped[uuid.UUID | None] = fk("software_inventory", index=False)
    evidence_id: Mapped[uuid.UUID] = fk("evidence", index=False)
    match_status: Mapped[str30] = mapped_column(default="candidate", server_default="candidate")
    confidence: Mapped[str20 | None]
    matching_reason: Mapped[str | None]
    review_status: Mapped[str30 | None]
    reviewed_by: Mapped[uuid.UUID | None] = actor()
    first_observed_at: Mapped[datetime | None]
    last_observed_at: Mapped[datetime | None]
