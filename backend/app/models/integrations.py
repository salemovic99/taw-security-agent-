"""Module C: integrations and evidence (tables 15-19)."""

import uuid
from datetime import datetime

from sqlalchemy import CheckConstraint, Index, UniqueConstraint, func
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import (
    SEVERITIES,
    Base,
    Identified,
    Json,
    Timestamps,
    actor,
    fk,
    flag,
    idx,
    one_of,
    same_site,
    str20,
    str30,
    str50,
    str100,
    str128,
    str150,
    str255,
)


class Integration(Identified, Timestamps, Base):
    __tablename__ = "integrations"
    __table_args__ = (CheckConstraint("sync_interval_minutes > 0", name="sync_interval_minutes"),)

    site_id: Mapped[uuid.UUID] = fk("sites")
    name: Mapped[str150]
    integration_type: Mapped[str50]
    # Name of a mounted secret, never the secret itself.
    secret_reference: Mapped[str255 | None]
    configuration: Mapped[Json | None]
    sync_interval_minutes: Mapped[int | None]
    status: Mapped[str30 | None]
    # Disabled until somebody explicitly approves it.
    is_enabled: Mapped[bool] = flag(False)
    last_success_at: Mapped[datetime | None]
    next_sync_at: Mapped[datetime | None]
    created_by: Mapped[uuid.UUID | None] = actor()


class IntegrationRun(Identified, Base):
    __tablename__ = "integration_runs"
    __table_args__ = (idx("integration_runs", "integration_id", "started_at"),)

    integration_id: Mapped[uuid.UUID] = fk("integrations", index=False)
    job_reference: Mapped[str100 | None]
    status: Mapped[str30]
    records_received: Mapped[int | None]
    records_processed: Mapped[int | None]
    records_rejected: Mapped[int | None]
    error_code: Mapped[str100 | None]
    error_message: Mapped[str | None]
    started_at: Mapped[datetime | None]
    completed_at: Mapped[datetime | None]


class Evidence(Identified, Base):
    """Append-only: a database trigger blocks changes (see the initial migration)."""

    __tablename__ = "evidence"
    __table_args__ = (
        same_site("asset_id", "assets"),
        CheckConstraint("integration_id IS NOT NULL OR submitted_by IS NOT NULL", name="provenance"),
        # Finds the latest record of a source.
        Index("ix_evidence_source", "integration_id", "source_record_reference", "collected_at"),
    )

    site_id: Mapped[uuid.UUID] = fk("sites")
    integration_id: Mapped[uuid.UUID | None] = fk("integrations")
    asset_id: Mapped[uuid.UUID | None] = mapped_column(index=True)
    submitted_by: Mapped[uuid.UUID | None] = actor()
    source_record_reference: Mapped[str255 | None]
    evidence_type: Mapped[str50 | None]
    content_hash: Mapped[str128] = mapped_column(index=True)
    sanitized_payload: Mapped[Json | None]
    storage_reference: Mapped[str | None]
    classification: Mapped[str30 | None]
    observed_at: Mapped[datetime | None]
    collected_at: Mapped[datetime] = mapped_column(server_default=func.now())
    retention_until: Mapped[datetime | None]


class ConfigurationSnapshot(Identified, Base):
    __tablename__ = "configuration_snapshots"
    __table_args__ = (
        UniqueConstraint(
            "asset_id", "configuration_type", "snapshot_version", name="uq_configuration_snapshots_version"
        ),
    )

    asset_id: Mapped[uuid.UUID] = fk("assets", index=False)
    evidence_id: Mapped[uuid.UUID] = fk("evidence", index=False)
    snapshot_version: Mapped[int | None]
    configuration_type: Mapped[str50 | None]
    configuration_hash: Mapped[str128 | None]
    sanitized_configuration: Mapped[Json | None]
    review_status: Mapped[str30 | None]
    captured_at: Mapped[datetime | None]


class SecurityEvent(Identified, Base):
    __tablename__ = "security_events"
    __table_args__ = (
        UniqueConstraint("integration_id", "external_event_id"),
        same_site("asset_id", "assets"),
        idx("security_events", "site_id", "observed_at"),
        one_of("severity", SEVERITIES),
    )

    site_id: Mapped[uuid.UUID] = fk("sites", index=False)
    integration_id: Mapped[uuid.UUID] = fk("integrations", index=False)
    asset_id: Mapped[uuid.UUID | None] = mapped_column(index=True)
    evidence_id: Mapped[uuid.UUID] = fk("evidence", index=False)
    external_event_id: Mapped[str255 | None]
    event_type: Mapped[str100 | None]
    category: Mapped[str100 | None]
    title: Mapped[str255 | None]
    severity: Mapped[str20 | None]
    status: Mapped[str30 | None]
    sanitized_details: Mapped[Json | None]
    observed_at: Mapped[datetime | None]
    received_at: Mapped[datetime | None]
