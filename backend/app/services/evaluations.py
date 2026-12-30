"""Compares the inventory with the published policies."""

from collections import defaultdict
from datetime import datetime, timedelta
from uuid import UUID

from sqlalchemy import Select, func, or_, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.domain.policy import RULE, Applicability, Facts, Observed, Outcome, evaluate
from app.models.identity import Site
from app.models.integrations import ConfigurationSnapshot
from app.models.network import Asset, AssetCompliance, AssetSourceRecord, NetworkZone, SoftwareInventory
from app.models.policies import PolicyVersion, SecurityEvaluation, SecurityPolicy
from app.services import findings

_COMPLIANCE_FIELDS = (
    "compliance_status",
    "enrollment_status",
    "protection_status",
    "firewall_status",
    "encryption_status",
    "update_status",
)
_ASSET_FIELDS = ("management_status", "availability_status", "operating_system")


def latest_evaluations() -> Select[tuple[UUID]]:
    """Ids of the current result for each asset and published policy."""
    return (
        select(SecurityEvaluation.id)
        .join(PolicyVersion, PolicyVersion.id == SecurityEvaluation.policy_version_id)
        .join(SecurityPolicy, SecurityPolicy.id == PolicyVersion.policy_id)
        .join(Asset, Asset.id == SecurityEvaluation.asset_id)
        .where(
            PolicyVersion.status == "published",
            SecurityPolicy.status == "active",
            Asset.lifecycle_status.is_distinct_from("retired"),
        )
        .distinct(SecurityEvaluation.asset_id, SecurityEvaluation.policy_version_id)
        .order_by(
            SecurityEvaluation.asset_id,
            SecurityEvaluation.policy_version_id,
            SecurityEvaluation.evaluated_at.desc(),
            SecurityEvaluation.id,
        )
    )


def _load_facts(db: Session, site_id: UUID) -> dict[UUID, Facts]:
    facts: dict[UUID, Facts] = {}
    assets: dict[UUID, Asset] = {}
    for asset, zone_type in db.execute(
        select(Asset, NetworkZone.zone_type)
        .outerjoin(NetworkZone, NetworkZone.id == Asset.zone_id)
        .where(Asset.site_id == site_id, Asset.lifecycle_status.is_distinct_from("retired"))
    ):
        assets[asset.id] = asset
        facts[asset.id] = Facts(asset.asset_type, zone_type)

    # Unchanged evidence is not stored again, but the source record knows when it was last confirmed.
    confirmed: dict[UUID, datetime] = {}
    for record in db.scalars(
        select(AssetSourceRecord)
        .join(Asset, Asset.id == AssetSourceRecord.asset_id)
        .where(Asset.site_id == site_id)
        .order_by(AssetSourceRecord.observed_at.asc().nulls_first(), AssetSourceRecord.id)
    ):
        if record.observed_at:
            confirmed[record.evidence_id] = record.observed_at
        if record.asset_id in facts:
            for name in _ASSET_FIELDS:
                value = getattr(assets[record.asset_id], name)
                if value and value != "unknown":
                    facts[record.asset_id].asset[name] = Observed(value, record.observed_at, record.evidence_id)

    # Several sources report different parts, so each field comes from the newest source that knows it.
    latest = (
        select(AssetCompliance.id)
        .join(Asset, Asset.id == AssetCompliance.asset_id)
        .where(Asset.site_id == site_id)
        .distinct(AssetCompliance.asset_id, AssetCompliance.integration_id)
        .order_by(
            AssetCompliance.asset_id, AssetCompliance.integration_id, AssetCompliance.observed_at.desc().nulls_last()
        )
    )
    for row in db.scalars(
        select(AssetCompliance)
        .where(AssetCompliance.id.in_(latest))
        .order_by(AssetCompliance.observed_at.asc().nulls_first(), AssetCompliance.id)
    ):
        if row.asset_id in facts:
            for name in _COMPLIANCE_FIELDS:
                value = getattr(row, name)
                if value and value != "unknown":
                    facts[row.asset_id].compliance[name] = Observed(value, row.observed_at, row.evidence_id)

    for snapshot in db.scalars(
        select(ConfigurationSnapshot)
        .join(Asset, Asset.id == ConfigurationSnapshot.asset_id)
        .where(Asset.site_id == site_id)
        .distinct(ConfigurationSnapshot.asset_id)
        .order_by(
            ConfigurationSnapshot.asset_id,
            ConfigurationSnapshot.captured_at.desc().nulls_last(),
            ConfigurationSnapshot.snapshot_version.desc(),
        )
    ):
        if snapshot.asset_id in facts:
            facts[snapshot.asset_id].configuration = Observed(
                (snapshot.sanitized_configuration or {}).get("lines", []),
                confirmed.get(snapshot.evidence_id, snapshot.captured_at),
                snapshot.evidence_id,
            )

    for software in db.scalars(
        select(SoftwareInventory).join(Asset, Asset.id == SoftwareInventory.asset_id).where(Asset.site_id == site_id)
    ):
        if software.asset_id in facts:
            facts[software.asset_id].software.setdefault(software.product_name.casefold(), []).append(
                Observed(software.version, software.last_observed_at, software.evidence_id)
            )
    return facts


def _store(
    db: Session,
    site_id: UUID,
    asset_id: UUID,
    version: PolicyVersion,
    outcome: Outcome,
    previous: SecurityEvaluation | None,
    now: datetime,
) -> SecurityEvaluation:
    """A new row for each change. An unchanged result only gets a new time."""
    observed = {"value": outcome.observed.value} if outcome.observed else None
    evidence_id = outcome.observed.evidence_id if outcome.observed else None
    if (
        previous
        and previous.result == outcome.result
        and previous.observed_value == observed
        and previous.evidence_id == evidence_id
        and previous.evaluation_message == outcome.message
    ):
        previous.evaluated_at = now
        return previous
    evaluation = SecurityEvaluation(
        site_id=site_id,
        asset_id=asset_id,
        policy_version_id=version.id,
        evidence_id=evidence_id,
        result=outcome.result,
        expected_value=version.expected_state,
        observed_value=observed,
        confidence="unknown" if outcome.result == "unknown" else "high",
        evaluation_message=outcome.message,
        evaluated_at=now,
    )
    db.add(evaluation)
    db.flush()
    return evaluation


def evaluate_site(db: Session, site_id: UUID, now: datetime) -> dict[str, int]:
    """Evaluate all assets of a site. Failures become findings. The caller holds the lock of the site."""
    stale_after = timedelta(hours=get_settings().stale_after_hours)
    versions = db.execute(
        select(PolicyVersion, SecurityPolicy)
        .join(SecurityPolicy, SecurityPolicy.id == PolicyVersion.policy_id)
        .join(Site, Site.organization_id == SecurityPolicy.organization_id)
        .where(
            Site.id == site_id,
            SecurityPolicy.status == "active",
            PolicyVersion.status == "published",
            or_(SecurityPolicy.site_id.is_(None), SecurityPolicy.site_id == site_id),
        )
        .order_by(SecurityPolicy.code)
    ).all()
    counts: dict[str, int] = defaultdict(int)
    if not versions:
        return counts
    previous = {
        (e.asset_id, e.policy_version_id): e
        for e in db.scalars(
            select(SecurityEvaluation).where(
                SecurityEvaluation.id.in_(latest_evaluations().where(SecurityEvaluation.site_id == site_id))
            )
        )
    }
    all_facts = _load_facts(db, site_id)
    for version, policy in versions:
        rule = RULE.validate_python(version.expected_state)
        scope = Applicability.model_validate(version.applicability or {})
        for asset_id, facts in all_facts.items():
            outcome = evaluate(rule, scope, facts, now, stale_after)
            before = previous.get((asset_id, version.id))
            if outcome.result == "not_applicable" and before is None:
                continue  # stored only when it replaces an earlier result
            evaluation = _store(db, site_id, asset_id, version, outcome, before, now)
            counts[outcome.result] += 1
            observed = outcome.observed
            if outcome.result == "fail" and observed and observed.evidence_id and observed.observed_at:
                findings.detect(
                    db,
                    site_id=site_id,
                    asset_id=asset_id,
                    # The policy, not its version: a new version must not duplicate findings.
                    key=str(policy.id),
                    title=policy.name,
                    description=outcome.message,
                    category=policy.category or "policy",
                    severity=version.default_severity or "medium",
                    confidence="high",
                    source_type="policy",
                    evidence_id=observed.evidence_id,
                    observed_at=observed.observed_at,
                    now=now,
                    policy_version_id=version.id,
                    evaluation_id=evaluation.id,
                )
    db.flush()
    return counts


def control_results(db: Session, asset_id: UUID) -> tuple[int, int]:
    """Number of passed and failed policies of one asset."""
    rows = dict(
        db.execute(
            select(SecurityEvaluation.result, func.count())
            .where(SecurityEvaluation.id.in_(latest_evaluations().where(SecurityEvaluation.asset_id == asset_id)))
            .group_by(SecurityEvaluation.result)
        )
        .tuples()
        .all()
    )
    return rows.get("pass", 0), rows.get("fail", 0)
