"""Collects what an AI run may use. Read-only.

Each record is added with the permission that a person needs to see it. Records
for which the requesting user lacks the permission are never loaded.
"""

from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any
from uuid import UUID

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.domain.access import Access
from app.domain.ai import Source
from app.domain.lifecycle import CLOSED, UNFINISHED_TASKS
from app.models.findings import FindingEvidence, RiskAssessment, RiskException, SecurityFinding
from app.models.integrations import ConfigurationSnapshot, Evidence, Integration, SecurityEvent
from app.models.network import Asset, NetworkZone
from app.models.policies import PolicyVersion, SecurityEvaluation, SecurityPolicy, ZoneCommunicationPolicy
from app.models.remediation import RemediationTask
from app.models.vulnerabilities import VulnerabilityAdvisory, VulnerabilityMatch
from app.services import knowledge
from app.services.ai_model import LanguageModel
from app.services.evaluations import latest_evaluations

EVENT_WINDOW = timedelta(days=30)


@dataclass
class Collector:
    db: Session
    access: Access
    organization_id: UUID
    site_id: UUID
    now: datetime
    sources: list[Source] = field(default_factory=list)
    gaps: list[str] = field(default_factory=list)

    def may(self, permission: str, what: str) -> bool:
        if self.access.allows(permission, self.site_id):
            return True
        self.gaps.append(f"You have no permission to see {what}, so this was not considered.")
        return False

    def add(self, kind: str, title: str, content: Any, permission: str, **values: Any) -> None:
        if isinstance(content, dict):  # an empty value would only cost space
            content = {key: value for key, value in content.items() if value not in (None, "", [], {})}
        self.sources.append(Source(kind=kind, title=title, content=content, permission=permission, **values))


def _fields(record: Any, *names: str) -> dict[str, Any]:
    return {name: getattr(record, name) for name in names}


def latest_risk() -> Any:
    return (
        select(RiskAssessment)
        .distinct(RiskAssessment.finding_id)
        .order_by(RiskAssessment.finding_id, RiskAssessment.assessed_at.desc(), RiskAssessment.id)
        .subquery()
    )


# --- One finding -------------------------------------------------------------


def _asset(c: Collector, asset: Asset) -> None:
    zone = c.db.get(NetworkZone, asset.zone_id) if asset.zone_id else None
    names = (
        "asset_type",
        "vendor",
        "model",
        "primary_ip",
        "operating_system",
        "os_version",
        "firmware_version",
        "criticality",
        "management_status",
        "availability_status",
    )
    content = _fields(asset, *names)
    if zone:
        content |= {"zone": zone.name, "zone_type": zone.zone_type}
    c.add("asset", asset.display_name, content, "assets:read", record_id=asset.id, observed_at=asset.last_seen_at)
    if asset.criticality is None:
        c.gaps.append("Nobody has entered how critical the asset is for the business.")


def _finding_record(c: Collector, finding: SecurityFinding) -> None:
    names = ("finding_code", "description", "category", "severity", "confidence", "status", "source_type")
    content = _fields(finding, *names, "occurrence_count", "first_seen_at", "due_at")
    c.add(
        "finding", finding.title, content, "findings:read", record_id=finding.id, observed_at=finding.last_seen_at
    )


def _risk(c: Collector, finding_id: UUID) -> None:
    risk = c.db.scalars(
        select(RiskAssessment)
        .where(RiskAssessment.finding_id == finding_id)
        .order_by(RiskAssessment.assessed_at.desc(), RiskAssessment.id)
        .limit(1)
    ).one_or_none()
    if risk is None:
        c.gaps.append("The risk of this finding has not been calculated yet.")
        return
    factors = ("technical_severity", "asset_criticality", "network_exposure", "threat_relevance", "missing_controls")
    content = _fields(
        risk, *factors, "calculated_score", "adjusted_score", "risk_level", "is_provisional", "evidence_coverage"
    )
    content["unknown_factors"] = [name for name in factors if getattr(risk, name) is None]
    c.add("risk_assessment", "Calculated risk", content, "risk:read", record_id=risk.id, observed_at=risk.assessed_at)
    for name in content["unknown_factors"]:
        c.gaps.append(f"The risk factor '{name.replace('_', ' ')}' is unknown.")


def _evaluations(c: Collector, *conditions: Any, limit: int) -> int:
    rows = c.db.execute(
        select(SecurityEvaluation, SecurityPolicy.name, PolicyVersion.expected_state, Asset.display_name)
        .join(PolicyVersion, PolicyVersion.id == SecurityEvaluation.policy_version_id)
        .join(SecurityPolicy, SecurityPolicy.id == PolicyVersion.policy_id)
        .join(Asset, Asset.id == SecurityEvaluation.asset_id)
        .where(
            SecurityEvaluation.site_id == c.site_id,
            SecurityEvaluation.id.in_(latest_evaluations()),
            SecurityEvaluation.result != "not_applicable",
            *conditions,
        )
        .order_by(SecurityEvaluation.result, SecurityPolicy.name, Asset.display_name)
        .limit(limit)
    ).all()
    for evaluation, policy, expected, asset in rows:
        content = {
            "asset": asset,
            "result": evaluation.result,
            "message": evaluation.evaluation_message,
            "expected": expected,
            "observed": evaluation.observed_value,
        }
        c.add(
            "evaluation",
            f"Policy: {policy}",
            content,
            "evaluations:read",
            record_id=evaluation.id,
            evidence_id=evaluation.evidence_id,
            observed_at=evaluation.evaluated_at,
        )
    return len(rows)


def _matches(c: Collector, *conditions: Any, limit: int) -> int:
    rows = c.db.execute(
        select(VulnerabilityMatch, VulnerabilityAdvisory, Asset.display_name)
        .join(VulnerabilityAdvisory, VulnerabilityAdvisory.id == VulnerabilityMatch.advisory_id)
        .join(Asset, Asset.id == VulnerabilityMatch.asset_id)
        .where(Asset.site_id == c.site_id, *conditions)
        .order_by(
            VulnerabilityAdvisory.cvss_score.desc().nulls_last(),
            VulnerabilityMatch.last_observed_at.desc().nulls_last(),
            VulnerabilityMatch.id,
        )
        .limit(limit)
    ).all()
    for match, advisory, asset in rows:
        names = ("vendor", "product", "affected_versions", "severity", "cvss_score", "remediation_summary")
        content = {
            "asset": asset,
            # Said explicitly, because this is the difference between a problem and a suspicion.
            "match_status": match.match_status,
            "confirmed_by_a_person": match.match_status == "confirmed",
            "matching_reason": match.matching_reason,
            "advisory": advisory.advisory_identifier,
        } | _fields(advisory, *names)
        c.add(
            "vulnerability_match",
            advisory.title or advisory.advisory_identifier,
            content,
            "vulnerabilities:read",
            record_id=match.id,
            evidence_id=match.evidence_id,
            observed_at=match.last_observed_at,
        )
    return len(rows)


def for_finding(c: Collector, finding: SecurityFinding) -> None:
    db = c.db
    _finding_record(c, finding)
    if c.may("risk:read", "risk assessments"):
        _risk(c, finding.id)
    asset = db.get(Asset, finding.asset_id) if finding.asset_id else None
    if asset and c.may("assets:read", "the asset"):
        _asset(c, asset)
    if asset and finding.policy_version_id and c.may("evaluations:read", "policy evaluations"):
        found = _evaluations(
            c,
            SecurityEvaluation.asset_id == asset.id,
            SecurityEvaluation.policy_version_id == finding.policy_version_id,
            limit=1,
        )
        if not found:
            c.gaps.append("The policy behind this finding is no longer evaluated.")
    if finding.vulnerability_match_id and c.may("vulnerabilities:read", "vulnerabilities"):
        _matches(c, VulnerabilityMatch.id == finding.vulnerability_match_id, limit=1)
    if c.may("remediation:read", "remediation tasks"):
        tasks = db.scalars(
            select(RemediationTask)
            .where(RemediationTask.finding_id == finding.id)
            .order_by(RemediationTask.updated_at.desc())
            .limit(3)
        )
        for task in tasks:
            content = _fields(task, "task_code", "description", "recommended_action", "priority", "status", "due_at")
            c.add(
                "remediation_task",
                task.title,
                content,
                "remediation:read",
                record_id=task.id,
                observed_at=task.updated_at,
            )
    if c.may("risk_exceptions:read", "risk exceptions"):
        exceptions = db.scalars(
            select(RiskException).where(
                RiskException.finding_id == finding.id, RiskException.status.in_(("requested", "approved"))
            )
        )
        for item in exceptions:
            content = _fields(item, "status", "justification", "compensating_controls", "expires_at")
            c.add(
                "risk_exception",
                "Risk exception",
                content,
                "risk_exceptions:read",
                record_id=item.id,
                observed_at=item.updated_at,
            )
    if asset and c.may("security_events:read", "security events"):
        _events(c, SecurityEvent.asset_id == asset.id, limit=3)
    if c.may("evidence:read", "evidence"):
        evidence = db.scalars(
            select(Evidence)
            .join(FindingEvidence, FindingEvidence.evidence_id == Evidence.id)
            .where(FindingEvidence.finding_id == finding.id, Evidence.site_id == c.site_id)
            .order_by(Evidence.observed_at.desc().nulls_last(), Evidence.id)
            .limit(4)
        ).all()
        for item in evidence:
            c.add(
                "evidence",
                (item.evidence_type or "evidence").replace("_", " "),
                item.sanitized_payload or {},
                "evidence:read",
                record_id=item.id,
                evidence_id=item.id,
                observed_at=item.observed_at,
            )
        if not evidence:
            c.gaps.append("No evidence is linked to this finding.")


def _events(c: Collector, *conditions: Any, limit: int) -> None:
    events = c.db.scalars(
        select(SecurityEvent)
        .where(SecurityEvent.site_id == c.site_id, SecurityEvent.observed_at >= c.now - EVENT_WINDOW, *conditions)
        .order_by(SecurityEvent.observed_at.desc(), SecurityEvent.id)
        .limit(limit)
    )
    for event in events:
        c.add(
            "security_event",
            event.title or "Security event",
            _fields(event, "event_type", "category", "severity", "status", "sanitized_details"),
            "security_events:read",
            record_id=event.id,
            evidence_id=event.evidence_id,
            observed_at=event.observed_at,
        )


# --- A whole site ------------------------------------------------------------


def for_network(c: Collector) -> None:
    db = c.db
    if c.may("network_zones:read", "network zones"):
        zones = db.scalars(
            select(NetworkZone).where(NetworkZone.site_id == c.site_id).order_by(NetworkZone.vlan_id, NetworkZone.name)
        ).all()
        if zones:
            names = ("name", "zone_type", "vlan_id", "subnet", "trust_level", "status")
            content = {"zones": [_fields(zone, *names) for zone in zones]}
            c.add("network_zones", "Network zones", content, "network_zones:read")
        else:
            c.gaps.append("No network zones have been entered.")
    if c.may("policies:read", "security policies"):
        _zone_rules(c)
    if c.may("evaluations:read", "policy evaluations"):
        is_configuration = PolicyVersion.expected_state["check"].astext == "configuration"
        if not _evaluations(c, is_configuration, limit=8):
            c.gaps.append("No configuration has been compared with an approved baseline.")
    if c.may("evidence:read", "device configurations"):
        snapshots = db.execute(
            select(ConfigurationSnapshot, Asset.display_name)
            .join(Asset, Asset.id == ConfigurationSnapshot.asset_id)
            .where(Asset.site_id == c.site_id, Asset.lifecycle_status.is_distinct_from("retired"))
            .distinct(ConfigurationSnapshot.asset_id, ConfigurationSnapshot.configuration_type)
            .order_by(
                ConfigurationSnapshot.asset_id,
                ConfigurationSnapshot.configuration_type,
                ConfigurationSnapshot.captured_at.desc().nulls_last(),
            )
            .limit(6)
        ).all()
        for snapshot, asset in snapshots:
            c.add(
                "configuration",
                f"Configuration of {asset}",
                snapshot.sanitized_configuration or {},
                "evidence:read",
                record_id=snapshot.id,
                evidence_id=snapshot.evidence_id,
                observed_at=snapshot.captured_at,
            )
        if not snapshots:
            c.gaps.append("No device configuration has been imported.")
    c.gaps.append("No source reports the actual traffic between zones. Only settings were compared.")


def _zone_rules(c: Collector) -> None:
    names = {zone.id: zone.name for zone in c.db.scalars(select(NetworkZone).where(NetworkZone.site_id == c.site_id))}
    rules = c.db.scalars(
        select(ZoneCommunicationPolicy)
        .join(PolicyVersion, PolicyVersion.id == ZoneCommunicationPolicy.policy_version_id)
        .where(ZoneCommunicationPolicy.site_id == c.site_id, PolicyVersion.status == "published")
        .limit(20)
    ).all()
    if not rules:
        c.gaps.append("No approved rules for the communication between zones exist.")
        return
    content = [
        {
            "from": names.get(rule.source_zone_id),
            "to": names.get(rule.destination_zone_id, "a zone of another site"),
            "expected": rule.expected_state,
            "purpose": rule.approved_purpose,
        }
        for rule in rules
    ]
    c.add("zone_rules", "Approved communication between zones", {"rules": content}, "policies:read")


def for_vulnerabilities(c: Collector) -> None:
    if not c.may("vulnerabilities:read", "vulnerabilities"):
        return
    counts = dict(
        c.db.execute(
            select(VulnerabilityMatch.match_status, func.count())
            .join(Asset, Asset.id == VulnerabilityMatch.asset_id)
            .where(Asset.site_id == c.site_id)
            .group_by(VulnerabilityMatch.match_status)
        ).all()
    )
    if not counts:
        return
    c.add("summary", "Number of vulnerability matches by status", counts, "vulnerabilities:read", observed_at=c.now)
    _matches(c, VulnerabilityMatch.match_status != "rejected", limit=8)
    if counts.get("candidate"):
        c.gaps.append("Candidate matches are based on names and versions. Nobody has confirmed them yet.")


def _overview(c: Collector) -> None:
    """Counted by the database. A language model must not count."""
    db = c.db
    if c.may("findings:read", "findings"):
        is_open = SecurityFinding.status.not_in(CLOSED)
        here = SecurityFinding.site_id == c.site_id

        def count(*conditions: Any) -> int:
            return db.scalar(select(func.count()).select_from(SecurityFinding).where(here, *conditions)) or 0

        def by(column: Any) -> dict[str, int]:
            return dict(db.execute(select(column, func.count()).where(here, is_open).group_by(column)).all())

        month = timedelta(days=30)
        content = {
            "open": count(is_open),
            "open_by_severity": by(SecurityFinding.severity),
            "open_by_status": by(SecurityFinding.status),
            "overdue": count(is_open, SecurityFinding.due_at < c.now),
            "first_detected_in_the_last_30_days": count(SecurityFinding.first_seen_at >= c.now - month),
            "first_detected_in_the_30_days_before": count(
                SecurityFinding.first_seen_at >= c.now - 2 * month, SecurityFinding.first_seen_at < c.now - month
            ),
            "resolved_in_the_last_30_days": count(SecurityFinding.resolved_at >= c.now - month),
        }
        c.add("summary", "Number of security findings", content, "findings:read", observed_at=c.now)
    if c.may("integrations:read", "integrations"):
        rows = db.scalars(select(Integration).where(Integration.site_id == c.site_id).order_by(Integration.name)).all()
        content = {"sources": [_fields(row, "name", "is_enabled", "status", "last_success_at") for row in rows]}
        if rows:
            c.add("summary", "State of the data sources", content, "integrations:read", observed_at=c.now)
        failing = [row.name for row in rows if row.is_enabled and row.status == "failed"]
        if failing:
            c.gaps.append(f"These data sources are failing: {', '.join(failing)}.")
        elif not rows:
            c.gaps.append("No data source exists.")


def _top_findings(c: Collector, limit: int) -> None:
    if not c.access.allows("findings:read", c.site_id):
        return
    # The order reveals the risk, so without that permission it depends on the date only.
    with_risk = c.access.allows("risk:read", c.site_id)
    risk = latest_risk()
    score = func.coalesce(risk.c.adjusted_score, risk.c.calculated_score)
    order = [score.desc().nulls_last()] if with_risk else []
    rows = c.db.execute(
        select(SecurityFinding, Asset.display_name, score, risk.c.risk_level, risk.c.is_provisional)
        .outerjoin(Asset, Asset.id == SecurityFinding.asset_id)
        .outerjoin(risk, risk.c.finding_id == SecurityFinding.id)
        .where(SecurityFinding.site_id == c.site_id, SecurityFinding.status.not_in(CLOSED))
        .order_by(*order, SecurityFinding.last_seen_at.desc().nulls_last(), SecurityFinding.id)
        .limit(limit)
    ).all()
    if with_risk and any(row.is_provisional is not False for row in rows):
        c.gaps.append("Some risk scores are provisional or missing, because some information is incomplete.")
    for finding, asset, value, level, provisional in rows:
        content = _fields(finding, "finding_code", "severity", "status", "due_at")
        if c.access.allows("assets:read", c.site_id):
            content["asset"] = asset
        # Stored under the stricter permission, so that others cannot read the risk in the result.
        permission = "risk:read" if with_risk else "findings:read"
        if with_risk:
            content |= {"risk_score": value, "risk_level": level, "risk_is_provisional": provisional}
        c.add(
            "finding", finding.title, content, permission, record_id=finding.id, observed_at=finding.last_seen_at
        )


def for_report(c: Collector) -> None:
    _overview(c)
    db = c.db
    if c.may("evaluations:read", "policy evaluations"):
        rows = db.execute(
            select(SecurityEvaluation.result, func.count())
            .where(SecurityEvaluation.site_id == c.site_id, SecurityEvaluation.id.in_(latest_evaluations()))
            .group_by(SecurityEvaluation.result)
        ).all()
        if rows:
            c.add(
                "summary", "Number of policy evaluations by result", dict(rows), "evaluations:read", observed_at=c.now
            )
        else:
            c.gaps.append("No policy has been evaluated yet.")
        unclear = dict(rows).get("unknown")
        if unclear:
            c.gaps.append(f"{unclear} policy evaluations have no clear result, because information is missing or old.")
    if c.may("remediation:read", "remediation tasks"):
        here = select(RemediationTask.id).join(SecurityFinding).where(SecurityFinding.site_id == c.site_id)
        counts = dict(
            db.execute(
                select(RemediationTask.status, func.count())
                .where(RemediationTask.id.in_(here))
                .group_by(RemediationTask.status)
            ).all()
        )
        overdue = db.scalar(
            select(func.count())
            .select_from(RemediationTask)
            .where(
                RemediationTask.id.in_(here),
                RemediationTask.due_at < c.now,
                RemediationTask.status.in_(UNFINISHED_TASKS),
            )
        )
        content = {"by_status": counts, "overdue": overdue or 0}
        c.add("summary", "Number of remediation tasks", content, "remediation:read", observed_at=c.now)
    _top_findings(c, 8)


# --- A question --------------------------------------------------------------


def _mentioned(column: Any, question: str) -> Any:
    """True when the value of the column occurs in the question. The question is a bound parameter."""
    return func.strpos(func.lower(question), func.lower(column)) > 0


def for_question(c: Collector, question: str, model: LanguageModel, model_name: str) -> None:
    db = c.db
    if c.access.allows("findings:read", c.site_id):
        for finding in db.scalars(
            select(SecurityFinding)
            .where(SecurityFinding.site_id == c.site_id, _mentioned(SecurityFinding.finding_code, question))
            .limit(2)
        ):
            for_finding(c, finding)
    if c.access.allows("assets:read", c.site_id):
        mentioned = or_(_mentioned(Asset.display_name, question), _mentioned(Asset.hostname, question))
        assets = db.scalars(
            select(Asset)
            .where(Asset.site_id == c.site_id, func.length(Asset.display_name) > 2, mentioned)
            .order_by(Asset.display_name)
            .limit(3)
        ).all()
        for asset in assets:
            _asset(c, asset)
            if c.access.allows("evaluations:read", c.site_id):
                _evaluations(c, SecurityEvaluation.asset_id == asset.id, limit=4)
    if c.access.allows(knowledge.READ, c.site_id):
        db.commit()  # no open transaction while the model works
        vector = model.embed([question])[0]
        _documents(c, knowledge.search(db, c.access, c.organization_id, c.site_id, vector, model_name))
    _overview(c)
    _top_findings(c, 5)


def _documents(c: Collector, found: Iterable[tuple[Any, str]]) -> None:
    for document, text in found:
        permission = knowledge.READ
        if document.classification == "confidential":  # only editors find these; later readers must be editors too
            permission = next(code for code in knowledge.EDITORS if c.access.allows(code, document.site_id))
        c.add(
            "document",
            f"{document.title} ({document.version})" if document.version else document.title or "Document",
            text,
            permission,
            record_id=document.id,
        )
