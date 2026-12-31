"""Security overview, global search and platform settings.

Every number is counted with the query of the list that it links to. Both therefore always agree, and the
permissions of the list also apply to the number.
"""

from collections.abc import Callable
from datetime import UTC, datetime, time, timedelta
from typing import Annotated, Any
from uuid import UUID

from fastapi import APIRouter, Depends, Query
from sqlalchemy import Select, func, select
from sqlalchemy.orm import Session

from app.api.deps import Config, CurrentPrincipal, Db, Principal, require
from app.api.findings import exception_query, finding_query, task_query
from app.api.integrations import list_integrations
from app.api.inventory import asset_query, compliance_query, list_events
from app.api.listing import Paging
from app.api.operations_schemas import DashboardOut, Metric, PlatformOut, SearchGroup, SearchHit
from app.api.policies import evaluation_query, match_query, visible_policies
from app.models.ai import KnowledgeDocument
from app.models.findings import SecurityFinding
from app.models.network import Asset, AssetCompliance
from app.models.policies import SecurityEvaluation, SecurityPolicy
from app.services import knowledge

router = APIRouter()
TREND_WEEKS = 8
HITS = 5


def _text(value: Any) -> str:
    if isinstance(value, bool):
        return str(value).lower()
    return value.isoformat() if isinstance(value, datetime) else str(value)


class _Metrics:
    """Collects numbers, for one site or for all sites that the user may see."""

    def __init__(self, db: Session, principal: Principal, site_id: UUID | None) -> None:
        self.db, self.principal = db, principal
        self.scope: dict[str, Any] = {"site_id": site_id} if site_id else {}
        self.items: list[Metric] = []

    def may(self, permission: str) -> bool:
        return self.principal.access.allows_somewhere(permission)

    def add(self, group: str, key: str, value: int, resource: str, params: dict[str, Any]) -> None:
        texts = {name: _text(item) for name, item in params.items()}
        self.items.append(Metric(group=group, key=key, value=value, resource=resource, params=texts))

    def count(
        self, group: str, key: str, resource: str, build: Callable[..., Select[Any]], **filters: Any
    ) -> None:
        params = self.scope | filters
        rows = build(self.principal, **params).order_by(None).subquery()
        self.add(group, key, self.db.scalar(select(func.count()).select_from(rows)) or 0, resource, params)

    def split(
        self,
        group: str,
        resource: str,
        build: Callable[..., Select[Any]],
        column: Any,
        name: str,
        always: tuple[str, ...] = (),
        **filters: Any,
    ) -> None:
        """One number for each value of the column. Values in "always" are shown even when they are 0."""
        params = self.scope | filters
        rows = build(self.principal, **params).add_columns(column.label("split_value")).order_by(None).subquery()
        found = {
            str(value): count
            for value, count in self.db.execute(
                select(rows.c.split_value, func.count()).group_by(rows.c.split_value).order_by(func.count().desc())
            )
            if value is not None
        }
        for value in dict.fromkeys((*always, *found)):
            self.add(group, value, found.get(value, 0), resource, params | {name: value})


@router.get("/dashboard", tags=["dashboard"])
def read_dashboard(
    principal: CurrentPrincipal, db: Db, settings: Config, site_id: UUID | None = None
) -> DashboardOut:
    """Contains only the parts for which the user has the permission."""
    now = datetime.now(UTC)
    m = _Metrics(db, principal, site_id)

    if m.may("assets:read"):

        def assets(principal: Principal, **filters: Any) -> Select[Any]:
            return asset_query(principal, settings, **filters)

        m.count("assets", "total", "/assets", assets, in_use=True)
        for status in ("managed", "unmanaged", "unknown"):
            m.count("assets", status, "/assets", assets, in_use=True, management_status=status)
        for state in ("current", "stale", "unknown"):
            m.count("inventory_coverage", state, "/assets", assets, in_use=True, freshness=state)
        if m.may("evaluations:read"):
            m.count("assessment_coverage", "assessed", "/assets", assets, in_use=True, assessed=True)
            m.count("assessment_coverage", "not_assessed", "/assets", assets, in_use=True, assessed=False)

    if m.may("findings:read"):
        findings = "/findings"
        m.count("findings", "open", findings, finding_query, status="open")
        m.count("findings", "overdue", findings, finding_query, overdue=True)
        m.split(
            "findings_by_severity",
            findings,
            finding_query,
            SecurityFinding.severity,
            "severity",
            ("critical", "high", "medium", "low"),
            status="open",
        )
        m.split("findings_by_site", findings, finding_query, SecurityFinding.site_id, "site_id", status="open")
        m.split("findings_by_asset_type", findings, finding_query, Asset.asset_type, "asset_type", status="open")

    if m.may("vulnerabilities:read"):
        matches = "/vulnerability-matches"
        m.count("vulnerabilities", "to_review", matches, match_query, match_status="candidate")
        m.count("vulnerabilities", "confirmed", matches, match_query, match_status="confirmed")
        # Whole days, so that the link still shows the same records a moment later.
        end = datetime.combine(now.date() + timedelta(days=1), time(), UTC)
        for week in reversed(range(TREND_WEEKS)):
            before = end - timedelta(weeks=week)
            start = before - timedelta(weeks=1)
            m.count(
                "vulnerability_trend",
                start.date().isoformat(),
                matches,
                match_query,
                match_status="not_rejected",
                first_seen_from=start,
                first_seen_before=before,
            )

    if m.may("compliance:read"):
        m.split(
            "endpoint_compliance",
            "/endpoint-compliance",
            compliance_query,
            AssetCompliance.compliance_status,
            "compliance_status",
            ("compliant", "noncompliant", "unknown"),
        )
    if m.may("evaluations:read"):
        m.split(
            "network_compliance",
            "/security-evaluations",
            evaluation_query,
            SecurityEvaluation.result,
            "result",
            ("pass", "fail", "unknown"),
            category="network",
        )
    if m.may("remediation:read"):
        m.count("remediation", "overdue", "/remediation-tasks", task_query, overdue=True)
        for status in ("open", "in_progress", "completed"):
            m.count("remediation", status, "/remediation-tasks", task_query, status=status)
    if m.may("risk_exceptions:read"):
        m.count("risk_exceptions", "requested", "/risk-exceptions", exception_query, status="requested")
        m.count("risk_exceptions", "approved", "/risk-exceptions", exception_query, status="approved")
        m.count("risk_exceptions", "ending_soon", "/risk-exceptions", exception_query, ending_soon=True)
    if m.may("integrations:read"):
        states = [item.health for item in list_integrations(principal, db, site_id)]
        for health in dict.fromkeys(("healthy", "failing", *states)):
            m.add("integrations", health, states.count(health), "/integrations", m.scope | {"health": health})

    events = []
    if m.may("security_events:read"):
        events = list_events(principal, db, Paging(limit=8), site_id=site_id).items
    return DashboardOut(
        generated_at=now, stale_after_hours=settings.stale_after_hours, metrics=m.items, recent_events=events
    )


# --- Search ------------------------------------------------------------------


@router.get("/search", tags=["dashboard"])
def search(
    q: Annotated[str, Query(min_length=2, max_length=100)], principal: CurrentPrincipal, db: Db, settings: Config
) -> list[SearchGroup]:
    """The first results of each kind of record that the user may see."""
    may = principal.access.allows_somewhere
    groups: list[SearchGroup] = []

    def add(
        kind: Any, query: Select[Any], order: Any, describe: Callable[[Any], tuple[str | None, str | None]]
    ) -> None:
        plain = query.order_by(None)
        total = db.scalar(select(func.count()).select_from(plain.subquery())) or 0
        if not total:
            return
        hits = []
        for row in db.execute(plain.order_by(order).limit(HITS)):
            title, detail = describe(row)
            hits.append(SearchHit(kind=kind, id=row[0].id, title=title or "Untitled", detail=detail))
        groups.append(SearchGroup(kind=kind, total=total, hits=hits))

    if may("assets:read"):
        add(
            "asset",
            asset_query(principal, settings, q=q),
            Asset.display_name,
            lambda row: (row[0].display_name, row[0].primary_ip),
        )
    if may("findings:read"):
        add(
            "finding",
            finding_query(principal, q=q),
            SecurityFinding.last_seen_at.desc().nulls_last(),
            lambda row: (row[0].title, f"{row[0].finding_code}, {row.asset_name or 'no asset'}"),
        )
    if may("vulnerabilities:read"):
        add(
            "vulnerability",
            match_query(principal, q=q),
            Asset.display_name,
            lambda row: (row[1].title, f"{row[1].advisory_identifier}, {row[2]}"),
        )
    if may("remediation:read"):
        tasks = task_query(principal, q=q)
        add("remediation_task", tasks, SecurityFinding.title, lambda row: (row[0].title, row[0].task_code))
    if may("policies:read"):
        policies = select(SecurityPolicy).where(
            visible_policies(principal),
            SecurityPolicy.name.icontains(q, autoescape=True) | SecurityPolicy.code.icontains(q, autoescape=True),
        )
        add("policy", policies, SecurityPolicy.name, lambda row: (row[0].name, row[0].code))
    if may(knowledge.READ):
        documents = select(KnowledgeDocument).where(
            knowledge.visible(principal.access, principal.user.organization_id),
            KnowledgeDocument.title.icontains(q, autoescape=True),
        )
        add("document", documents, KnowledgeDocument.title, lambda row: (row[0].title, row[0].version))
    return groups


# --- Settings ----------------------------------------------------------------


@router.get("/platform-settings", tags=["organizations"])
def read_platform_settings(
    principal: Annotated[Principal, Depends(require("organizations:read"))], settings: Config
) -> PlatformOut:
    return PlatformOut(
        environment=settings.app_env,
        sign_in=settings.auth_mode,
        session_idle_minutes=settings.session_idle_minutes,
        session_absolute_hours=settings.session_absolute_hours,
        stale_after_hours=settings.stale_after_hours,
        ai_model=settings.ai_model,
        ai_embedding_model=settings.ai_embedding_model,
    )
