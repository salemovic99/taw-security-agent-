"""Findings, risk assessments, risk exceptions and remediation tasks."""

from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Response
from sqlalchemy import Select, and_, case, func, or_, select
from sqlalchemy.orm import aliased

from app.api.deps import CurrentPrincipal, Db, Principal, authorize, require_somewhere
from app.api.listing import (
    Paging,
    audit_export,
    check_site,
    csv_response,
    export_rows,
    fetch_page,
    in_scope,
    load,
    load_with_finding,
)
from app.api.schemas import Page
from app.api.security_schemas import (
    AssessmentCreate,
    AssessmentOut,
    CommentCreate,
    CommentOut,
    ExceptionCreate,
    ExceptionDecision,
    ExceptionOut,
    FindingDetail,
    FindingOut,
    FindingStatus,
    FindingStatusChange,
    FindingUpdate,
    HistoryOut,
    LinkedEvidence,
    PersonOut,
    RiskLevel,
    ScoringVersionOut,
    Severity,
    TaskCreate,
    TaskOut,
    TaskStatus,
    TaskStatusChange,
    TaskUpdate,
)
from app.core.errors import AppError
from app.domain.inventory import AssetType
from app.domain.lifecycle import CLOSED, FINDING_CHANGES, TASK_CHANGES, UNFINISHED_TASKS
from app.models.findings import (
    FindingComment,
    FindingEvidence,
    FindingHistory,
    RiskAssessment,
    RiskException,
    SecurityFinding,
)
from app.models.identity import Site, User
from app.models.integrations import Evidence
from app.models.network import Asset
from app.models.remediation import RemediationTask
from app.services import findings as service
from app.services import remediation, risk

router = APIRouter()
Pages = Annotated[Paging, Depends()]
Search = Annotated[str | None, Query(max_length=100)]
ReadFindings = Annotated[Principal, Depends(require_somewhere("findings:read"))]


def _page(items: list[Any], total: int, paging: Paging) -> Any:
    return Page(items=items, total=total, limit=paging.limit, offset=paging.offset)


# --- Findings ----------------------------------------------------------------

_LATEST_RISK = (
    select(
        RiskAssessment.finding_id,
        func.coalesce(RiskAssessment.adjusted_score, RiskAssessment.calculated_score).label("risk_score"),
        RiskAssessment.risk_level,
        RiskAssessment.is_provisional,
    )
    .distinct(RiskAssessment.finding_id)
    .order_by(RiskAssessment.finding_id, RiskAssessment.assessed_at.desc(), RiskAssessment.id)
    .subquery()
)
_SEVERITY_RANK = case(
    {"critical": 4, "high": 3, "medium": 2, "low": 1}, value=SecurityFinding.severity, else_=0
)
_SORT = {
    "finding_code": SecurityFinding.finding_code,
    "title": SecurityFinding.title,
    "severity": _SEVERITY_RANK,
    "risk_score": _LATEST_RISK.c.risk_score,
    "last_seen_at": SecurityFinding.last_seen_at,
    "due_at": SecurityFinding.due_at,
}


def _base_query(principal: Principal) -> Select[Any]:
    """The risk stays empty where the person has no permission for it. Sorting and filters then reveal nothing."""
    may_see_risk = in_scope(principal, "risk:read", SecurityFinding.site_id)
    return (
        select(
            SecurityFinding,
            Asset.display_name.label("asset_name"),
            _LATEST_RISK.c.risk_score,
            _LATEST_RISK.c.risk_level,
            _LATEST_RISK.c.is_provisional,
        )
        .outerjoin(Asset, Asset.id == SecurityFinding.asset_id)
        .outerjoin(_LATEST_RISK, and_(_LATEST_RISK.c.finding_id == SecurityFinding.id, may_see_risk))
    )


def finding_query(
    principal: ReadFindings,
    q: Search = None,
    site_id: UUID | None = None,
    asset_id: UUID | None = None,
    owner_id: UUID | None = None,
    severity: Severity | None = None,
    status: FindingStatus | Literal["open"] | None = None,
    risk_level: RiskLevel | None = None,
    source_type: Literal["policy", "vulnerability"] | None = None,
    asset_type: AssetType | None = None,
    overdue: bool = False,
) -> Select[Any]:
    query = _base_query(principal).where(in_scope(principal, "findings:read", SecurityFinding.site_id))
    if q:
        columns = (SecurityFinding.title, SecurityFinding.finding_code, Asset.display_name)
        query = query.where(or_(*(column.icontains(q, autoescape=True) for column in columns)))
    for column, value in (
        (SecurityFinding.site_id, site_id),
        (SecurityFinding.asset_id, asset_id),
        (SecurityFinding.owner_id, owner_id),
        (SecurityFinding.severity, severity),
        (SecurityFinding.source_type, source_type),
        (_LATEST_RISK.c.risk_level, risk_level),
        (Asset.asset_type, asset_type),
    ):
        if value is not None:
            query = query.where(column == value)
    if status == "open":
        query = query.where(SecurityFinding.status.not_in(CLOSED))
    elif status:
        query = query.where(SecurityFinding.status == status)
    if overdue:
        query = query.where(SecurityFinding.due_at < datetime.now(UTC), SecurityFinding.status.not_in(CLOSED))
    return query


FindingQuery = Annotated[Select[Any], Depends(finding_query)]


def _finding_out(
    finding: SecurityFinding, asset_name: str | None, score: Any, level: str | None, provisional: bool | None
) -> FindingOut:
    return FindingOut.model_validate(finding).model_copy(
        update={
            "asset_name": asset_name,
            "risk_score": score,
            "risk_level": level,
            "risk_is_provisional": provisional,
        }
    )


@router.get("/findings", tags=["findings"])
def list_findings(
    query: FindingQuery,
    db: Db,
    paging: Pages,
    sort: Literal["finding_code", "title", "severity", "risk_score", "last_seen_at", "due_at"] = "last_seen_at",
) -> Page[FindingOut]:
    rows, total = fetch_page(db, query.order_by(paging.sorted(_SORT[sort]), SecurityFinding.id), paging)
    return _page([_finding_out(*row) for row in rows], total, paging)


@router.get("/findings/export.csv", tags=["findings"], response_class=Response)
def export_findings(query: FindingQuery, principal: ReadFindings, db: Db) -> Response:
    with_site = query.join(Site, Site.id == SecurityFinding.site_id).add_columns(Site.name)
    rows = export_rows(db, with_site.order_by(Site.name, SecurityFinding.finding_code))
    audit_export(db, principal, "finding.exported", len(rows))
    columns = (
        "finding_code",
        "title",
        "asset_name",
        "severity",
        "status",
        "risk_score",
        "risk_level",
        "risk_is_provisional",
        "occurrence_count",
        "first_seen_at",
        "last_seen_at",
        "due_at",
    )
    return csv_response(
        "findings.csv",
        ["site", *columns],
        [
            (site, *(getattr(out, column) for column in columns))
            for *row, site in rows
            for out in (_finding_out(*row),)
        ],
    )


def _allowed(principal: Principal, changes: dict[str, str], site_id: UUID) -> list[str]:
    return [status for status, permission in changes.items() if principal.access.allows(permission, site_id)]


def _detail(db: Db, principal: Principal, finding_id: UUID) -> FindingDetail:
    row = db.execute(_base_query(principal).where(SecurityFinding.id == finding_id)).one()
    finding: SecurityFinding = row[0]
    evidence = db.execute(
        select(Evidence, FindingEvidence.relationship_type)
        .join(FindingEvidence, FindingEvidence.evidence_id == Evidence.id)
        .where(FindingEvidence.finding_id == finding.id)
        .order_by(Evidence.observed_at.desc().nulls_last(), Evidence.id)
        .limit(50)
    )
    history = db.execute(
        select(FindingHistory, User.display_name)
        .outerjoin(User, User.id == FindingHistory.actor_id)
        .where(FindingHistory.finding_id == finding.id)
        .order_by(FindingHistory.changed_at.desc(), FindingHistory.id)
        .limit(200)
    )
    comments = db.execute(
        select(FindingComment, User.display_name)
        .join(User, User.id == FindingComment.user_id)
        .where(FindingComment.finding_id == finding.id)
        .order_by(FindingComment.created_at, FindingComment.id)
        .limit(200)
    )
    return FindingDetail(
        **_finding_out(*row).model_dump(),
        description=finding.description,
        owner_name=db.scalar(select(User.display_name).where(User.id == finding.owner_id)),
        allowed_changes=_allowed(principal, FINDING_CHANGES[finding.status], finding.site_id),
        evidence=[
            LinkedEvidence(
                evidence_id=e.id, evidence_type=e.evidence_type, relationship_type=kind, observed_at=e.observed_at
            )
            for e, kind in evidence
        ],
        history=[HistoryOut.model_validate(h).model_copy(update={"actor_name": name}) for h, name in history],
        comments=[CommentOut.model_validate(c).model_copy(update={"author_name": name}) for c, name in comments],
    )


@router.get("/findings/{finding_id}", tags=["findings"])
def read_finding(finding_id: UUID, principal: CurrentPrincipal, db: Db) -> FindingDetail:
    load(db, principal, SecurityFinding, finding_id, "findings:read")
    return _detail(db, principal, finding_id)


@router.patch("/findings/{finding_id}", tags=["findings"])
def update_finding(finding_id: UUID, body: FindingUpdate, principal: CurrentPrincipal, db: Db) -> FindingDetail:
    finding = load(db, principal, SecurityFinding, finding_id, "findings:triage", lock=True)
    service.update(db, principal.user, finding, body.model_dump(exclude_unset=True))
    db.commit()
    return _detail(db, principal, finding_id)


@router.post("/findings/{finding_id}/status", tags=["findings"])
def change_finding_status(
    finding_id: UUID, body: FindingStatusChange, principal: CurrentPrincipal, db: Db
) -> FindingDetail:
    finding = load(db, principal, SecurityFinding, finding_id, "findings:read", lock=True)
    permission = FINDING_CHANGES[finding.status].get(body.status)
    if permission:  # an impossible change is refused by the service
        authorize(db, principal, permission, finding.site_id)
    service.change_status(
        db,
        principal.user,
        finding,
        body.status,
        reason=body.reason,
        evidence_id=body.evidence_id,
        now=datetime.now(UTC),
    )
    db.commit()
    return _detail(db, principal, finding_id)


@router.post("/findings/{finding_id}/comments", status_code=201, tags=["findings"])
def add_comment(finding_id: UUID, body: CommentCreate, principal: CurrentPrincipal, db: Db) -> CommentOut:
    finding = load(db, principal, SecurityFinding, finding_id, "findings:comment")
    comment = service.add_comment(db, principal.user, finding, body.comment)
    db.commit()
    return CommentOut.model_validate(comment).model_copy(update={"author_name": principal.user.display_name})


# --- Risk --------------------------------------------------------------------


@router.get("/risk-scoring", tags=["risk"])
def read_scoring(
    principal: Annotated[Principal, Depends(require_somewhere("risk:read"))], db: Db
) -> ScoringVersionOut:
    version = risk.scoring_version(db, principal.user.organization_id)
    db.commit()  # the first call creates version 1
    return ScoringVersionOut.model_validate(version)


@router.get("/risk-assessments", tags=["risk"])
def list_assessments(finding_id: UUID, principal: CurrentPrincipal, db: Db, paging: Pages) -> Page[AssessmentOut]:
    load(db, principal, SecurityFinding, finding_id, "risk:read")
    query = (
        select(RiskAssessment)
        .where(RiskAssessment.finding_id == finding_id)
        .order_by(RiskAssessment.assessed_at.desc(), RiskAssessment.id)
    )
    rows, total = fetch_page(db, query, paging)
    return _page([AssessmentOut.model_validate(a) for (a,) in rows], total, paging)


@router.post("/risk-assessments", status_code=201, tags=["risk"])
def create_assessment(body: AssessmentCreate, principal: CurrentPrincipal, db: Db) -> AssessmentOut:
    finding = load(db, principal, SecurityFinding, body.finding_id, "risk:assess", lock=True)
    assessment = risk.review(
        db,
        principal.user,
        finding,
        values=body.model_dump(include=set(risk.REVIEWABLE)),
        adjusted_score=body.adjusted_score,
        justification=body.justification,
        now=datetime.now(UTC),
    )
    db.commit()
    return AssessmentOut.model_validate(assessment)


def _exception_out(exception: RiskException, finding: SecurityFinding, name: str | None) -> ExceptionOut:
    return ExceptionOut.model_validate(exception).model_copy(
        update={
            "finding_code": finding.finding_code,
            "finding_title": finding.title,
            "site_id": finding.site_id,
            "requested_by_name": name,
        }
    )


def exception_query(
    principal: Annotated[Principal, Depends(require_somewhere("risk_exceptions:read"))],
    finding_id: UUID | None = None,
    site_id: UUID | None = None,
    status: Literal["requested", "approved", "rejected", "expired", "revoked"] | None = None,
    ending_soon: bool = False,
) -> Select[Any]:
    """ending_soon: accepted risks that end within 30 days."""
    query = (
        select(RiskException, SecurityFinding, User.display_name)
        .join(SecurityFinding, SecurityFinding.id == RiskException.finding_id)
        .join(User, User.id == RiskException.requested_by)
        .where(in_scope(principal, "risk_exceptions:read", SecurityFinding.site_id))
        .order_by(RiskException.created_at.desc(), RiskException.id)
    )
    for column, value in (
        (RiskException.finding_id, finding_id),
        (SecurityFinding.site_id, site_id),
        (RiskException.status, status),
    ):
        if value is not None:
            query = query.where(column == value)
    if ending_soon:
        limit = datetime.now(UTC) + timedelta(days=30)
        query = query.where(RiskException.status == "approved", RiskException.expires_at <= limit)
    return query


@router.get("/risk-exceptions", tags=["risk"])
def list_exceptions(
    query: Annotated[Select[Any], Depends(exception_query)], db: Db, paging: Pages
) -> Page[ExceptionOut]:
    rows, total = fetch_page(db, query, paging)
    return _page([_exception_out(*row) for row in rows], total, paging)


@router.post("/risk-exceptions", status_code=201, tags=["risk"])
def request_exception(body: ExceptionCreate, principal: CurrentPrincipal, db: Db) -> ExceptionOut:
    finding = load(db, principal, SecurityFinding, body.finding_id, "risk_exceptions:request", lock=True)
    exception = risk.request_exception(
        db, principal.user, finding, **body.model_dump(exclude={"finding_id"}), now=datetime.now(UTC)
    )
    db.commit()
    return _exception_out(exception, finding, principal.user.display_name)


@router.post("/risk-exceptions/{exception_id}/decision", tags=["risk"])
def decide_exception(
    exception_id: UUID, body: ExceptionDecision, principal: CurrentPrincipal, db: Db
) -> ExceptionOut:
    exception, finding = load_with_finding(
        db, principal, RiskException, exception_id, "risk_exceptions:approve", lock=True
    )
    risk.decide_exception(db, principal.user, exception, finding, body.decision, body.reason, datetime.now(UTC))
    db.commit()
    name = db.scalar(select(User.display_name).where(User.id == exception.requested_by))
    return _exception_out(exception, finding, name)


# --- Remediation -------------------------------------------------------------


def _task_out(
    principal: Principal, task: RemediationTask, finding: SecurityFinding, assigned_name: str | None
) -> TaskOut:
    def may(status: str, permission: str) -> bool:
        """The same rules as change_task_status(), so that nobody is offered an action that is then refused."""
        mine = task.assigned_to == principal.user.id
        allowed = principal.access.allows(permission, finding.site_id)
        if permission == remediation.WORK:
            return (mine and allowed) or principal.access.allows(remediation.MANAGE, finding.site_id)
        return allowed and not (mine and status == "verified")

    changes = [status for status, permission in TASK_CHANGES[task.status or "open"].items() if may(status, permission)]
    return TaskOut.model_validate(task).model_copy(
        update={
            "finding_code": finding.finding_code,
            "finding_title": finding.title,
            "site_id": finding.site_id,
            "assigned_name": assigned_name,
            "allowed_changes": changes,
        }
    )


ReadTasks = Annotated[Principal, Depends(require_somewhere("remediation:read"))]


def task_query(
    principal: ReadTasks,
    q: Search = None,
    finding_id: UUID | None = None,
    site_id: UUID | None = None,
    status: TaskStatus | None = None,
    mine: bool = False,
    overdue: bool = False,
) -> Select[Any]:
    assigned = aliased(User)
    query = (
        select(RemediationTask, SecurityFinding, assigned.display_name)
        .join(SecurityFinding, SecurityFinding.id == RemediationTask.finding_id)
        .outerjoin(assigned, assigned.id == RemediationTask.assigned_to)
        .where(in_scope(principal, "remediation:read", SecurityFinding.site_id))
    )
    if q:
        columns = (RemediationTask.title, RemediationTask.task_code, SecurityFinding.title)
        query = query.where(or_(*(column.icontains(q, autoescape=True) for column in columns)))
    for column, value in (
        (RemediationTask.finding_id, finding_id),
        (SecurityFinding.site_id, site_id),
        (RemediationTask.status, status),
        (RemediationTask.assigned_to, principal.user.id if mine else None),
    ):
        if value is not None:
            query = query.where(column == value)
    if overdue:
        query = query.where(
            RemediationTask.due_at < datetime.now(UTC), RemediationTask.status.in_(UNFINISHED_TASKS)
        )
    return query


@router.get("/remediation-tasks", tags=["remediation"])
def list_tasks(
    query: Annotated[Select[Any], Depends(task_query)],
    principal: ReadTasks,
    db: Db,
    paging: Pages,
    sort: Literal["due_at", "title", "task_code"] = "due_at",
) -> Page[TaskOut]:
    ordered = query.order_by(paging.sorted(getattr(RemediationTask, sort)), RemediationTask.id)
    rows, total = fetch_page(db, ordered, paging)
    return _page([_task_out(principal, *row) for row in rows], total, paging)


@router.get("/remediation-assignees", tags=["remediation"])
def list_assignees(site_id: UUID, principal: CurrentPrincipal, db: Db) -> list[PersonOut]:
    check_site(db, principal, site_id, "remediation:manage")
    people = remediation.assignees(db, principal.user.organization_id, site_id)
    return [PersonOut.model_validate(user) for user in people]


def _assigned_name(db: Db, task: RemediationTask) -> str | None:
    return db.scalar(select(User.display_name).where(User.id == task.assigned_to)) if task.assigned_to else None


@router.post("/remediation-tasks", status_code=201, tags=["remediation"])
def create_task(body: TaskCreate, principal: CurrentPrincipal, db: Db) -> TaskOut:
    finding = load(db, principal, SecurityFinding, body.finding_id, "remediation:manage", lock=True)
    values = body.model_dump(exclude={"finding_id"})
    task = remediation.create(db, principal.user, finding, values, datetime.now(UTC))
    db.commit()
    return _task_out(principal, task, finding, _assigned_name(db, task))


@router.patch("/remediation-tasks/{task_id}", tags=["remediation"])
def update_task(task_id: UUID, body: TaskUpdate, principal: CurrentPrincipal, db: Db) -> TaskOut:
    task, finding = load_with_finding(db, principal, RemediationTask, task_id, "remediation:manage", lock=True)
    remediation.update(db, principal.user, task, finding, body.model_dump(exclude_unset=True))
    db.commit()
    return _task_out(principal, task, finding, _assigned_name(db, task))


@router.post("/remediation-tasks/{task_id}/status", tags=["remediation"])
def change_task_status(task_id: UUID, body: TaskStatusChange, principal: CurrentPrincipal, db: Db) -> TaskOut:
    task, finding = load_with_finding(db, principal, RemediationTask, task_id, "remediation:read", lock=True)
    permission = TASK_CHANGES[task.status or "open"].get(body.status)
    may_manage = principal.access.allows(remediation.MANAGE, finding.site_id)
    if permission and not (permission == remediation.WORK and may_manage):
        authorize(db, principal, permission, finding.site_id)
    if body.status == "cancelled" and not body.comment:
        raise AppError(422, "reason_required", "Give a reason for this change.")
    remediation.change_status(
        db,
        principal.user,
        task,
        finding,
        body.status,
        comment=body.comment,
        evidence_id=body.evidence_id,
        may_manage=may_manage,
        now=datetime.now(UTC),
    )
    db.commit()
    return _task_out(principal, task, finding, _assigned_name(db, task))
