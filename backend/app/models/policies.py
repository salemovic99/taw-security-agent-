"""Module D: security policies and assessments (tables 20-23)."""

import uuid
from datetime import datetime

from sqlalchemy import UniqueConstraint, func
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import (
    CONFIDENCES,
    EVALUATION_RESULTS,
    SEVERITIES,
    Base,
    Created,
    Identified,
    Json,
    Timestamps,
    actor,
    fk,
    idx,
    one_of,
    same_site,
    str20,
    str30,
    str50,
    str100,
    str150,
    str200,
)


class SecurityPolicy(Identified, Timestamps, Base):
    __tablename__ = "security_policies"
    __table_args__ = (
        UniqueConstraint(
            "organization_id",
            "site_id",
            "code",
            name="uq_security_policies_scope_code",
            postgresql_nulls_not_distinct=True,
        ),
    )

    organization_id: Mapped[uuid.UUID] = fk("organizations", index=False)
    site_id: Mapped[uuid.UUID | None] = fk("sites")
    code: Mapped[str100]
    name: Mapped[str200]
    category: Mapped[str50 | None]
    description: Mapped[str | None]
    owner_id: Mapped[uuid.UUID | None] = actor()
    status: Mapped[str30 | None]
    framework_reference: Mapped[str150 | None]


class PolicyVersion(Identified, Created, Base):
    __tablename__ = "policy_versions"
    __table_args__ = (UniqueConstraint("policy_id", "version"), one_of("default_severity", SEVERITIES))

    policy_id: Mapped[uuid.UUID] = fk("security_policies", index=False)
    version: Mapped[int]
    expected_state: Mapped[Json | None]
    applicability: Mapped[Json | None]
    default_severity: Mapped[str20 | None]
    change_summary: Mapped[str | None]
    status: Mapped[str30 | None]
    created_by: Mapped[uuid.UUID | None] = actor()
    approved_by: Mapped[uuid.UUID | None] = actor()
    published_at: Mapped[datetime | None]


class ZoneCommunicationPolicy(Identified, Base):
    __tablename__ = "zone_communication_policies"
    __table_args__ = (same_site("source_zone_id", "network_zones"),)

    site_id: Mapped[uuid.UUID] = fk("sites")
    source_zone_id: Mapped[uuid.UUID] = mapped_column(index=True)
    # May belong to another site (for example a branch to HQ policy).
    destination_zone_id: Mapped[uuid.UUID] = fk("network_zones")
    policy_version_id: Mapped[uuid.UUID] = fk("policy_versions")
    approved_purpose: Mapped[str | None]
    expected_state: Mapped[str30 | None]
    approval_reference: Mapped[str150 | None]
    approved_by: Mapped[uuid.UUID | None] = actor()
    status: Mapped[str30 | None]
    effective_at: Mapped[datetime | None]
    expires_at: Mapped[datetime | None]


class SecurityEvaluation(Identified, Base):
    __tablename__ = "security_evaluations"
    __table_args__ = (
        same_site("asset_id", "assets"),
        idx("security_evaluations", "asset_id", "evaluated_at"),
        one_of("result", EVALUATION_RESULTS),
        one_of("confidence", CONFIDENCES),
    )

    site_id: Mapped[uuid.UUID] = fk("sites")
    asset_id: Mapped[uuid.UUID]
    policy_version_id: Mapped[uuid.UUID] = fk("policy_versions")
    evidence_id: Mapped[uuid.UUID | None] = fk("evidence", index=False)
    result: Mapped[str30]
    expected_value: Mapped[Json | None]
    observed_value: Mapped[Json | None]
    confidence: Mapped[str20 | None]
    evaluation_message: Mapped[str | None]
    evaluated_at: Mapped[datetime] = mapped_column(server_default=func.now())
