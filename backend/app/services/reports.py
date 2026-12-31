"""Contents of the ten reports.

A report is a stored snapshot. PDF and CSV are made from the same snapshot, so both always say the same, also when
the data has changed in the meantime.
"""

import logging
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Literal, get_args
from uuid import UUID

from sqlalchemy import Select, func, or_, select
from sqlalchemy.orm import Session, aliased

from app.core.config import get_settings
from app.core.errors import AppError
from app.db.base import RISK_LEVELS, SEVERITIES
from app.domain.access import Access
from app.domain.inventory import freshness, integration_health
from app.domain.lifecycle import CLOSED, UNFINISHED_TASKS
from app.domain.riyadh import riyadh
from app.models.findings import RiskAssessment, RiskException, SecurityFinding
from app.models.identity import Site, User
from app.models.integrations import Integration, IntegrationRun, SecurityEvent
from app.models.network import Asset, AssetCompliance, NetworkZone
from app.models.operations import Report
from app.models.policies import PolicyVersion, SecurityEvaluation, SecurityPolicy, ZoneCommunicationPolicy
from app.models.remediation import RemediationTask
from app.models.vulnerabilities import VulnerabilityAdvisory, VulnerabilityMatch
from app.services import audit, identity
from app.services.evaluations import latest_evaluations

logger = logging.getLogger("taw.reports")

READ = "reports:read"
GENERATE = "reports:generate"
ROW_LIMIT = 2000
MAX_UNFINISHED = 3
ABANDONED_AFTER = timedelta(hours=1)

ReportType = Literal[
    "daily_operations",
    "weekly_posture",
    "monthly_executive",
    "asset_inventory",
    "vulnerability_management",
    "network_segmentation",
    "endpoint_compliance",
    "remediation_progress",
    "risk_acceptance",
    "integration_health",
]


@dataclass
class Builder:
    db: Session
    site: Site
    start: datetime
    now: datetime
    sections: list[dict[str, Any]]
    limitations: list[str]

    def __post_init__(self) -> None:
        self.stale_after = timedelta(hours=get_settings().stale_after_hours)

    def count(self, model: Any, *conditions: Any) -> int:
        return self.db.scalar(select(func.count()).select_from(model).where(*conditions)) or 0

    def groups(self, column: Any, *conditions: Any) -> dict[str, int]:
        rows = self.db.execute(select(column, func.count()).where(*conditions).group_by(column))
        return {value or "unknown": count for value, count in rows}

    def fresh(self, seen: datetime | None) -> str:
        return freshness(seen, self.now, self.stale_after)

    def add(
        self,
        title: str,
        columns: list[str],
        query: Select[Any],
        convert: Callable[[Any], list[Any]],
        limit: int = ROW_LIMIT,
    ) -> None:
        """Says how many records exist when not all of them are listed."""
        total = self.db.scalar(select(func.count()).select_from(query.order_by(None).subquery())) or 0
        rows = [[_plain(value) for value in convert(row)] for row in self.db.execute(query.limit(limit))]
        self.sections.append({"title": title, "columns": columns, "rows": rows, "total": total})
        if total > len(rows):
            self.limitations.append(f"'{title}' lists {len(rows)} of {total} records.")


def _plain(value: Any) -> str:
    if value is None:
        return "Unknown"
    if isinstance(value, datetime):
        return riyadh(value)
    if isinstance(value, bool):
        return "Yes" if value else "No"
    return str(value)


# --- Sections ----------------------------------------------------------------


def _latest_risk() -> Any:
    return (
        select(RiskAssessment)
        .distinct(RiskAssessment.finding_id)
        .order_by(RiskAssessment.finding_id, RiskAssessment.assessed_at.desc(), RiskAssessment.id)
        .subquery()
    )


def _findings(b: Builder, title: str, *conditions: Any, limit: int = ROW_LIMIT) -> None:
    risk = _latest_risk()
    score = func.coalesce(risk.c.adjusted_score, risk.c.calculated_score)
    b.add(
        title,
        ["Code", "Finding", "Asset", "Severity", "Risk", "Status", "Last detected", "Due"],
        select(SecurityFinding, Asset.display_name, score, risk.c.risk_level, risk.c.is_provisional)
        .outerjoin(Asset, Asset.id == SecurityFinding.asset_id)
        .outerjoin(risk, risk.c.finding_id == SecurityFinding.id)
        .where(SecurityFinding.site_id == b.site.id, *conditions)
        .order_by(score.desc().nulls_last(), SecurityFinding.finding_code),
        lambda row: [
            row[0].finding_code,
            row[0].title,
            row[1],
            row[0].severity,
            None if row[2] is None else f"{row[2]} {row[3]}{' (provisional)' if row[4] else ''}",
            row[0].status,
            row[0].last_seen_at,
            row[0].due_at or "Not set",
        ],
        limit,
    )


def _open_findings(b: Builder) -> None:
    _findings(b, "Open findings by risk", SecurityFinding.status.not_in(CLOSED), limit=50)


def _top_findings(b: Builder) -> None:
    _findings(b, "Most important open findings", SecurityFinding.status.not_in(CLOSED), limit=10)


def _new_findings(b: Builder) -> None:
    _findings(b, "Findings detected in the period", SecurityFinding.first_seen_at >= b.start)


def _resolved_findings(b: Builder) -> None:
    _findings(b, "Findings resolved in the period", SecurityFinding.resolved_at >= b.start)


def _tasks(b: Builder, title: str, *conditions: Any) -> None:
    b.add(
        title,
        ["Code", "Task", "Finding", "Priority", "Status", "Assigned to", "Due", "Verified"],
        select(RemediationTask, SecurityFinding.finding_code, User.display_name)
        .join(SecurityFinding, SecurityFinding.id == RemediationTask.finding_id)
        .outerjoin(User, User.id == RemediationTask.assigned_to)
        .where(SecurityFinding.site_id == b.site.id, *conditions)
        .order_by(RemediationTask.due_at.asc().nulls_last(), RemediationTask.task_code),
        lambda row: [
            row[0].task_code,
            row[0].title,
            row[1],
            row[0].priority or "Not set",
            row[0].status,
            row[2] or "Nobody",
            row[0].due_at or "Not set",
            row[0].verified_at or "No",
        ],
    )


def _overdue_tasks(b: Builder) -> None:
    _tasks(
        b,
        "Overdue remediation tasks",
        RemediationTask.due_at < b.now,
        RemediationTask.status.in_(UNFINISHED_TASKS),
    )


def _all_tasks(b: Builder) -> None:
    unfinished = RemediationTask.status.in_(UNFINISHED_TASKS)
    _tasks(
        b, "Unfinished tasks, and tasks changed in the period", or_(unfinished, RemediationTask.updated_at >= b.start)
    )


def _events(b: Builder) -> None:
    b.add(
        "Security events in the period",
        ["Observed", "Event", "Severity", "Category", "Asset"],
        select(SecurityEvent, Asset.display_name)
        .outerjoin(Asset, Asset.id == SecurityEvent.asset_id)
        .where(SecurityEvent.site_id == b.site.id, SecurityEvent.observed_at >= b.start)
        .order_by(SecurityEvent.observed_at.desc(), SecurityEvent.id),
        lambda row: [row[0].observed_at, row[0].title, row[0].severity, row[0].category, row[1]],
    )


def _evaluations(b: Builder, title: str, *conditions: Any) -> None:
    results = SecurityEvaluation.result
    counts = [func.count().filter(results == value) for value in ("pass", "fail", "unknown", "not_applicable")]
    b.add(
        title,
        ["Policy", "Category", "Pass", "Fail", "Unknown", "Not applicable"],
        select(SecurityPolicy.name, SecurityPolicy.category, *counts)
        .select_from(SecurityPolicy)
        .join(PolicyVersion, PolicyVersion.policy_id == SecurityPolicy.id)
        .join(SecurityEvaluation, SecurityEvaluation.policy_version_id == PolicyVersion.id)
        .where(SecurityEvaluation.site_id == b.site.id, SecurityEvaluation.id.in_(latest_evaluations()), *conditions)
        .group_by(SecurityPolicy.id, SecurityPolicy.name, SecurityPolicy.category)
        .order_by(SecurityPolicy.name),
        list,
    )


def _all_policies(b: Builder) -> None:
    _evaluations(b, "Policy results by asset count")


def _network_policies(b: Builder) -> None:
    _evaluations(b, "Network policy results by asset count", SecurityPolicy.category == "network")
    b.add(
        "Network policies that are not met",
        ["Asset", "Policy", "Reason", "Evaluated"],
        select(
            Asset.display_name,
            SecurityPolicy.name,
            SecurityEvaluation.evaluation_message,
            SecurityEvaluation.evaluated_at,
        )
        .select_from(Asset)
        .join(SecurityEvaluation, SecurityEvaluation.asset_id == Asset.id)
        .join(PolicyVersion, PolicyVersion.id == SecurityEvaluation.policy_version_id)
        .join(SecurityPolicy, SecurityPolicy.id == PolicyVersion.policy_id)
        .where(
            Asset.site_id == b.site.id,
            SecurityEvaluation.id.in_(latest_evaluations()),
            SecurityEvaluation.result == "fail",
            SecurityPolicy.category == "network",
        )
        .order_by(Asset.display_name, SecurityPolicy.name),
        list,
    )


def _zones(b: Builder) -> None:
    b.add(
        "Network zones",
        ["Zone", "Type", "VLAN", "Subnet", "Trust level", "Assets"],
        select(NetworkZone, func.count(Asset.id))
        .outerjoin(Asset, (Asset.zone_id == NetworkZone.id) & Asset.lifecycle_status.is_distinct_from("retired"))
        .where(NetworkZone.site_id == b.site.id, NetworkZone.status.is_distinct_from("retired"))
        .group_by(NetworkZone.id)
        .order_by(NetworkZone.name),
        lambda row: [row[0].name, row[0].zone_type, row[0].vlan_id, row[0].subnet, row[0].trust_level, row[1]],
    )
    source, destination = aliased(NetworkZone), aliased(NetworkZone)
    b.add(
        "Approved communication between zones",
        ["From", "To", "Expected", "Purpose", "Ends"],
        select(source.name, destination.name, ZoneCommunicationPolicy)
        .select_from(ZoneCommunicationPolicy)
        .join(source, source.id == ZoneCommunicationPolicy.source_zone_id)
        .join(destination, destination.id == ZoneCommunicationPolicy.destination_zone_id)
        .where(ZoneCommunicationPolicy.site_id == b.site.id)
        .order_by(source.name, destination.name, ZoneCommunicationPolicy.id),
        lambda row: [row[0], row[1], row[2].expected_state, row[2].approved_purpose, row[2].expires_at or "No end"],
    )
    unzoned = b.count(
        Asset, Asset.site_id == b.site.id, Asset.zone_id.is_(None), Asset.lifecycle_status.is_distinct_from("retired")
    )
    if unzoned:
        b.limitations.append(f"The zone of {unzoned} assets is unknown.")
    b.limitations.append(
        "The assessment compares recorded settings. No traffic between zones was measured or tested."
    )


def _matches(b: Builder) -> None:
    b.add(
        "Vulnerability matches",
        ["Advisory", "Title", "Severity", "CVSS", "Asset", "Status", "First seen", "Remedy"],
        select(VulnerabilityMatch, VulnerabilityAdvisory, Asset.display_name)
        .join(VulnerabilityAdvisory, VulnerabilityAdvisory.id == VulnerabilityMatch.advisory_id)
        .join(Asset, Asset.id == VulnerabilityMatch.asset_id)
        .where(Asset.site_id == b.site.id, VulnerabilityMatch.match_status != "rejected")
        .order_by(VulnerabilityAdvisory.cvss_score.desc().nulls_last(), Asset.display_name, VulnerabilityMatch.id),
        lambda row: [
            row[1].advisory_identifier,
            row[1].title,
            row[1].severity,
            row[1].cvss_score,
            row[2],
            row[0].match_status,
            row[0].first_observed_at,
            row[1].remediation_summary,
        ],
    )
    b.limitations.append(
        "A candidate is based on names and versions. Only confirmed matches have been checked by a person."
    )


def _latest_compliance() -> Select[Any]:
    return (
        select(AssetCompliance.id)
        .distinct(AssetCompliance.asset_id, AssetCompliance.integration_id)
        .order_by(
            AssetCompliance.asset_id, AssetCompliance.integration_id, AssetCompliance.observed_at.desc().nulls_last()
        )
    )


def _compliance(b: Builder) -> None:
    b.add(
        "Latest report of each source for each device",
        ["Asset", "Source", "Compliance", "Protection", "Firewall", "Encryption", "Updates", "Reported", "Data"],
        select(AssetCompliance, Asset.display_name, Integration.name)
        .join(Asset, Asset.id == AssetCompliance.asset_id)
        .join(Integration, Integration.id == AssetCompliance.integration_id)
        .where(
            Asset.site_id == b.site.id,
            Asset.lifecycle_status.is_distinct_from("retired"),
            AssetCompliance.id.in_(_latest_compliance()),
        )
        .order_by(Asset.display_name, Integration.name, AssetCompliance.id),
        lambda row: [
            row[1],
            row[2],
            row[0].compliance_status,
            row[0].protection_status,
            row[0].firewall_status,
            row[0].encryption_status,
            row[0].update_status,
            row[0].observed_at,
            b.fresh(row[0].observed_at),
        ],
    )


def _assets(b: Builder) -> None:
    b.add(
        "Assets",
        ["Name", "Type", "IP address", "Vendor", "Model", "Zone", "Management", "Criticality", "Last seen", "Data"],
        select(Asset, NetworkZone.name)
        .outerjoin(NetworkZone, NetworkZone.id == Asset.zone_id)
        .where(Asset.site_id == b.site.id, Asset.lifecycle_status.is_distinct_from("retired"))
        .order_by(Asset.display_name, Asset.id),
        lambda row: [
            row[0].display_name,
            row[0].asset_type,
            row[0].primary_ip,
            row[0].vendor,
            row[0].model,
            row[1],
            row[0].management_status,
            "Not rated" if row[0].criticality is None else row[0].criticality,
            row[0].last_seen_at,
            b.fresh(row[0].last_seen_at),
        ],
    )


def _exceptions(b: Builder) -> None:
    requester, approver = aliased(User), aliased(User)
    b.add(
        "Risk exceptions",
        ["Finding", "Title", "Status", "Justification", "Compensating controls", "Requested by", "Approved by", "Ends"],
        select(RiskException, SecurityFinding, requester.display_name, approver.display_name)
        .join(SecurityFinding, SecurityFinding.id == RiskException.finding_id)
        .join(requester, requester.id == RiskException.requested_by)
        .outerjoin(approver, approver.id == RiskException.approved_by)
        .where(
            SecurityFinding.site_id == b.site.id,
            or_(RiskException.status.in_(("requested", "approved")), RiskException.updated_at >= b.start),
        )
        .order_by(RiskException.expires_at, RiskException.id),
        lambda row: [
            row[1].finding_code,
            row[1].title,
            row[0].status,
            row[0].justification,
            row[0].compensating_controls or "None",
            row[2],
            row[3] or "Nobody",
            row[0].expires_at,
        ],
    )


def _integrations(b: Builder) -> None:
    b.add(
        "Integrations",
        ["Name", "Type", "State", "Last success", "Interval in minutes"],
        select(Integration).where(Integration.site_id == b.site.id).order_by(Integration.name, Integration.id),
        lambda row: [
            row[0].name,
            row[0].integration_type,
            _health(row[0], b.now),
            row[0].last_success_at or "Never",
            row[0].sync_interval_minutes,
        ],
    )


def _failed_runs(b: Builder) -> None:
    b.add(
        "Synchronizations with problems in the period",
        ["Started", "Integration", "Result", "Received", "Skipped", "Message"],
        select(IntegrationRun, Integration.name)
        .join(Integration, Integration.id == IntegrationRun.integration_id)
        .where(
            Integration.site_id == b.site.id,
            IntegrationRun.started_at >= b.start,
            IntegrationRun.status.in_(("failed", "partial")),
        )
        .order_by(IntegrationRun.started_at.desc(), IntegrationRun.id),
        lambda row: [
            row[0].started_at,
            row[1],
            row[0].status,
            row[0].records_received,
            row[0].records_rejected,
            row[0].error_message or "None",
        ],
    )


def _health(item: Integration, now: datetime) -> str:
    return integration_health(
        is_enabled=item.is_enabled,
        last_outcome=item.status,
        last_success=item.last_success_at,
        interval_minutes=item.sync_interval_minutes,
        now=now,
    )


# --- The ten reports ---------------------------------------------------------

# Every report contains risk levels and the state of remediation.
_ALWAYS = ("findings:read", "remediation:read", "risk:read")


@dataclass(frozen=True)
class Definition:
    title: str
    days: int
    sections: tuple[Callable[[Builder], None], ...]
    also_needs: tuple[str, ...] = ()

    @property
    def permissions(self) -> tuple[str, ...]:
        """Needed at the site to generate the report, and also to read it."""
        return (*_ALWAYS, *self.also_needs)


REPORTS: dict[str, Definition] = {
    "daily_operations": Definition(
        "Daily Security Operations Report",
        1,
        (_new_findings, _resolved_findings, _events, _overdue_tasks, _failed_runs),
        ("security_events:read", "integrations:read"),
    ),
    "weekly_posture": Definition(
        "Weekly Security Posture Report",
        7,
        (_open_findings, _new_findings, _resolved_findings, _all_policies, _overdue_tasks),
        ("evaluations:read",),
    ),
    "monthly_executive": Definition(
        "Monthly Executive Security Report", 30, (_top_findings, _overdue_tasks, _exceptions), ("risk_exceptions:read",)
    ),
    "asset_inventory": Definition("Asset Inventory Report", 30, (_assets,), ("assets:read",)),
    "vulnerability_management": Definition(
        "Vulnerability Management Report", 30, (_matches,), ("vulnerabilities:read",)
    ),
    "network_segmentation": Definition(
        "Network Segmentation Assessment", 30, (_zones, _network_policies), ("network_zones:read", "evaluations:read")
    ),
    "endpoint_compliance": Definition("Endpoint Compliance Report", 30, (_compliance,), ("compliance:read",)),
    "remediation_progress": Definition("Remediation Progress Report", 30, (_all_tasks,)),
    "risk_acceptance": Definition("Risk Acceptance Report", 30, (_exceptions,), ("risk_exceptions:read",)),
    "integration_health": Definition(
        "Integration Health Report", 7, (_integrations, _failed_runs), ("integrations:read",)
    ),
}
assert set(REPORTS) == set(get_args(ReportType))  # noqa: S101


def allowed(access: Access, permission: str, report_type: str, site_id: UUID) -> bool:
    return all(access.allows(code, site_id) for code in (permission, *REPORTS[report_type].permissions))


def _figures(b: Builder) -> list[list[str]]:
    here = SecurityFinding.site_id == b.site.id
    is_open = SecurityFinding.status.not_in(CLOSED)
    severities = b.groups(SecurityFinding.severity, here, is_open)
    risk = _latest_risk()
    levels = dict(
        b.db.execute(
            select(risk.c.risk_level, func.count())
            .join(SecurityFinding, SecurityFinding.id == risk.c.finding_id)
            .where(here, is_open)
            .group_by(risk.c.risk_level)
        )
        .tuples()
        .all()
    )
    task_states = dict(
        b.db.execute(
            select(RemediationTask.status, func.count())
            .join(SecurityFinding, SecurityFinding.id == RemediationTask.finding_id)
            .where(here)
            .group_by(RemediationTask.status)
        )
        .tuples()
        .all()
    )
    return [
        ["Open findings", str(sum(severities.values()))],
        ["Open findings by severity", ", ".join(f"{name} {severities.get(name, 0)}" for name in SEVERITIES)],
        ["Open findings by risk level", ", ".join(f"{name} {levels.get(name, 0)}" for name in RISK_LEVELS)],
        ["Overdue findings", str(b.count(SecurityFinding, here, is_open, SecurityFinding.due_at < b.now))],
        ["Detected in the period", str(b.count(SecurityFinding, here, SecurityFinding.first_seen_at >= b.start))],
        ["Resolved in the period", str(b.count(SecurityFinding, here, SecurityFinding.resolved_at >= b.start))],
        [
            "Remediation tasks",
            ", ".join(
                f"{name.replace('_', ' ')} {task_states.get(name, 0)}"
                for name in ("open", "in_progress", "completed", "verified", "cancelled")
            ),
        ],
    ]


def _coverage(b: Builder) -> list[list[str]]:
    in_use = (Asset.site_id == b.site.id, Asset.lifecycle_status.is_distinct_from("retired"))
    total = b.count(Asset, *in_use)
    current = b.count(Asset, *in_use, Asset.last_seen_at >= b.now - b.stale_after)
    clear = select(SecurityEvaluation.asset_id).where(
        SecurityEvaluation.id.in_(latest_evaluations()), SecurityEvaluation.result.in_(("pass", "fail"))
    )
    assessed = b.count(Asset, *in_use, Asset.id.in_(clear))
    sources = b.db.scalars(select(Integration).where(Integration.site_id == b.site.id)).all()
    working = [item for item in sources if _health(item, b.now) == "healthy"]
    times = [item.last_success_at for item in sources if item.is_enabled and item.last_success_at]

    hours = int(b.stale_after.total_seconds() // 3600)
    if not total:
        b.limitations.append("No assets are recorded, so nothing could be assessed.")
    if total > current:
        b.limitations.append(f"{total - current} of {total} assets were not confirmed in the last {hours} hours.")
    if total > assessed:
        b.limitations.append(f"{total - assessed} of {total} assets have no clear policy result.")
    if not sources:
        b.limitations.append("No integration exists. All information was entered by hand.")
    elif len(working) < len(sources):
        b.limitations.append(f"{len(sources) - len(working)} of {len(sources)} integrations are not working normally.")
    if sources and get_settings().app_env != "production":
        # Only mock adapters exist, and production refuses them.
        b.limitations.append("The integrations deliver synthetic test data.")
    risk = _latest_risk()
    provisional = b.db.scalar(
        select(func.count())
        .select_from(risk)
        .join(SecurityFinding, SecurityFinding.id == risk.c.finding_id)
        .where(SecurityFinding.site_id == b.site.id, SecurityFinding.status.not_in(CLOSED), risk.c.is_provisional)
    )
    if provisional:
        b.limitations.append(f"{provisional} risk scores are provisional, because information is missing.")
    b.limitations.append("Devices that no source reports are not included.")
    return [
        ["Assets in use", str(total)],
        [f"Confirmed in the last {hours} hours", f"{current} of {total}"],
        ["With a clear policy result", f"{assessed} of {total}"],
        ["Integrations working normally", f"{len(working)} of {len(sources)}"],
        ["Oldest last success of an active integration", riyadh(min(times)) if times else "Never"],
        ["Newest last success of an active integration", riyadh(max(times)) if times else "Never"],
    ]


# --- Requests and generation -------------------------------------------------


def _record(
    db: Session, organization_id: UUID, report: Report, action: str, actor_id: UUID | None, **values: Any
) -> None:
    audit.record(
        db,
        organization_id=organization_id,
        site_id=report.site_id,
        actor_id=actor_id,
        action=f"report.{action}",
        resource_type="report",
        resource_id=report.id,
        **values,
    )


def request(db: Session, actor: User, site_id: UUID, report_type: str, days: int | None, now: datetime) -> Report:
    """The caller has checked allowed()."""
    db.execute(select(User.id).where(User.id == actor.id).with_for_update())  # two requests at once count correctly
    unfinished = db.scalar(
        select(func.count())
        .select_from(Report)
        .where(Report.requested_by == actor.id, Report.status.in_(("queued", "running")))
    )
    if (unfinished or 0) >= MAX_UNFINISHED:
        raise AppError(409, "too_many_reports", "Wait until your other reports are finished.")
    definition = REPORTS[report_type]
    report = Report(
        site_id=site_id,
        requested_by=actor.id,
        report_type=report_type,
        report_title=definition.title,
        period_start=now - timedelta(days=days or definition.days),
        period_end=now,
        report_format="pdf,csv",
        classification="confidential",
        status="queued",
    )
    db.add(report)
    db.flush()
    _record(db, actor.organization_id, report, "requested", actor.id, new={"type": report_type})
    return report


def generate(db: Session, report_id: UUID, now: datetime) -> str | None:
    """Commits. A repeated job finds a finished report and ends."""
    row = db.execute(
        select(Report, Site, User)
        .join(Site, Site.id == Report.site_id)
        .join(User, User.id == Report.requested_by)
        .where(Report.id == report_id, Report.status.in_(("queued", "running")))
        .with_for_update(of=Report)
    ).one_or_none()
    if row is None:
        db.rollback()
        return None
    report, site, user = row
    kind = report.report_type or ""
    organization_id = site.organization_id
    # The person may have lost the permission since the request.
    if not user.is_active or not allowed(identity.load_access(db, user), GENERATE, kind, site.id):
        return _fail(db, report, organization_id, "not_permitted")
    try:
        with db.begin_nested():
            # The report describes the moment of its generation, so its period ends now.
            report.period_end = now
            builder = Builder(db, site, report.period_start or now, now, [], [])
            figures = _figures(builder)
            coverage = _coverage(builder)
            for section in REPORTS[kind].sections:
                section(builder)
            report.summary = {"figures": figures, "sections": builder.sections}
            report.coverage_summary = {
                "scope": f"{site.name} ({site.code})",
                "figures": coverage,
                "limitations": builder.limitations,
            }
            report.status = "completed"
            report.generated_at = now
    except Exception:
        logger.exception("Report %s failed", report_id)
        return _fail(db, report, organization_id, "internal_error")
    _record(db, organization_id, report, "generated", None)
    db.commit()
    return "completed"


def _fail(db: Session, report: Report, organization_id: UUID, reason: str) -> str:
    report.status = "failed"
    _record(db, organization_id, report, "generated", None, result="failure", new={"reason": reason})
    db.commit()
    return "failed"


def fail_unqueued(db: Session, report_id: UUID, organization_id: UUID) -> None:
    """The job could not be handed to the worker."""
    _fail(db, db.get_one(Report, report_id), organization_id, "queue_unavailable")


def close_abandoned(db: Session, now: datetime, limit: int = 200) -> int:
    """Ends reports whose job was lost. Commits."""
    rows = db.execute(
        select(Report, Site.organization_id)
        .join(Site, Site.id == Report.site_id)
        .where(Report.status.in_(("queued", "running")), Report.created_at < now - ABANDONED_AFTER)
        .limit(limit)
        .with_for_update(of=Report, skip_locked=True)
    ).all()
    for report, organization_id in rows:
        _fail(db, report, organization_id, "interrupted")
    return len(rows)
