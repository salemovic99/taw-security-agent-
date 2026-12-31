"""Security policies, evaluations and vulnerabilities."""

from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Query
from kombu.exceptions import OperationalError
from pydantic import AwareDatetime
from sqlalchemy import Select, or_, select

from app.api.deps import CurrentPrincipal, Db, Principal, authorize, require_somewhere
from app.api.listing import Paging, check_site, fetch_page, in_scope
from app.api.schemas import Page
from app.api.security_schemas import (
    AdvisoryOut,
    EvaluationOut,
    MatchOut,
    MatchReview,
    PolicyCreate,
    PolicyOut,
    PolicyUpdate,
    RunRequest,
    RunResult,
    Severity,
    VersionContent,
    VersionOut,
)
from app.core.errors import AppError, not_found
from app.domain.policy import Result
from app.models.identity import Site
from app.models.network import Asset
from app.models.operations import AuditLog
from app.models.policies import PolicyVersion, SecurityEvaluation, SecurityPolicy
from app.models.vulnerabilities import VulnerabilityAdvisory, VulnerabilityMatch
from app.services import audit, vulnerabilities
from app.services import policies as service
from app.services.analysis import lock_site
from app.services.evaluations import latest_evaluations

router = APIRouter()
Pages = Annotated[Paging, Depends()]
Search = Annotated[str | None, Query(max_length=100)]
REQUEST_INTERVAL = timedelta(minutes=2)


def _page(items: list[Any], total: int, paging: Paging) -> Any:
    return Page(items=items, total=total, limit=paging.limit, offset=paging.offset)


# --- Policies ----------------------------------------------------------------

ReadPolicies = Annotated[Principal, Depends(require_somewhere("policies:read"))]


def visible_policies(principal: Principal) -> Any:
    """Policies for the whole organization apply to every site, so everybody with the permission sees them."""
    return (SecurityPolicy.organization_id == principal.user.organization_id) & or_(
        SecurityPolicy.site_id.is_(None), in_scope(principal, "policies:read", SecurityPolicy.site_id)
    )


def _policy(db: Db, principal: Principal, policy_id: UUID, permission: str) -> SecurityPolicy:
    """Changing a policy for the whole organization needs an organization-wide permission."""
    policy = db.scalar(
        select(SecurityPolicy)
        .where(SecurityPolicy.id == policy_id, SecurityPolicy.organization_id == principal.user.organization_id)
        .with_for_update()
    )
    if policy is None:
        raise not_found("The policy")
    authorize(db, principal, permission, policy.site_id)
    return policy


@router.get("/security-policies", tags=["policies"])
def list_policies(
    principal: ReadPolicies,
    db: Db,
    paging: Pages,
    q: Search = None,
    status: Literal["draft", "active", "retired"] | None = None,
    sort: Literal["name", "code", "category"] = "name",
) -> Page[PolicyOut]:
    query = select(SecurityPolicy).where(visible_policies(principal))
    if q:
        query = query.where(
            or_(SecurityPolicy.name.icontains(q, autoescape=True), SecurityPolicy.code.icontains(q, autoescape=True))
        )
    if status:
        query = query.where(SecurityPolicy.status == status)
    rows, total = fetch_page(
        db, query.order_by(paging.sorted(getattr(SecurityPolicy, sort)), SecurityPolicy.id), paging
    )
    return _page([PolicyOut.model_validate(p) for (p,) in rows], total, paging)


@router.post("/security-policies", status_code=201, tags=["policies"])
def create_policy(body: PolicyCreate, principal: CurrentPrincipal, db: Db) -> PolicyOut:
    if body.site_id:
        check_site(db, principal, body.site_id, "policies:manage")
    else:
        authorize(db, principal, "policies:manage")
    values = body.model_dump(include={"code", "name", "category", "description", "framework_reference"})
    policy = service.create(db, principal.user, body.site_id, values, body.columns())
    db.commit()
    return PolicyOut.model_validate(policy)


@router.patch("/security-policies/{policy_id}", tags=["policies"])
def update_policy(policy_id: UUID, body: PolicyUpdate, principal: CurrentPrincipal, db: Db) -> PolicyOut:
    policy = _policy(db, principal, policy_id, "policies:manage")
    service.update(db, principal.user, policy, body.model_dump(exclude_unset=True))
    db.commit()
    return PolicyOut.model_validate(policy)


@router.post("/security-policies/{policy_id}/retire", tags=["policies"])
def retire_policy(policy_id: UUID, principal: CurrentPrincipal, db: Db) -> PolicyOut:
    policy = _policy(db, principal, policy_id, "policies:approve")
    service.retire(db, principal.user, policy)
    db.commit()
    return PolicyOut.model_validate(policy)


@router.get("/policy-versions", tags=["policies"])
def list_versions(policy_id: UUID, principal: ReadPolicies, db: Db) -> list[VersionOut]:
    versions = db.scalars(
        select(PolicyVersion)
        .join(SecurityPolicy, SecurityPolicy.id == PolicyVersion.policy_id)
        .where(PolicyVersion.policy_id == policy_id, visible_policies(principal))
        .order_by(PolicyVersion.version.desc())
    )
    return [VersionOut.model_validate(v) for v in versions]


@router.post("/security-policies/{policy_id}/versions", status_code=201, tags=["policies"])
def create_version(policy_id: UUID, body: VersionContent, principal: CurrentPrincipal, db: Db) -> VersionOut:
    policy = _policy(db, principal, policy_id, "policies:manage")
    version = service.add_version(db, principal.user, policy, body.columns())
    db.commit()
    return VersionOut.model_validate(version)


@router.post("/policy-versions/{version_id}/{decision}", tags=["policies"])
def decide_version(
    version_id: UUID, decision: Literal["publish", "reject"], principal: CurrentPrincipal, db: Db
) -> VersionOut:
    policy_id = db.scalar(select(PolicyVersion.policy_id).where(PolicyVersion.id == version_id))
    if policy_id is None:
        raise not_found("The version")
    policy = _policy(db, principal, policy_id, "policies:approve")  # locks the policy
    version = db.get_one(PolicyVersion, version_id)
    service.decide(db, principal.user, policy, version, publish=decision == "publish", now=datetime.now(UTC))
    db.commit()
    return VersionOut.model_validate(version)


# --- Evaluations -------------------------------------------------------------


def evaluation_query(
    principal: Annotated[Principal, Depends(require_somewhere("evaluations:read"))],
    q: Search = None,
    site_id: UUID | None = None,
    asset_id: UUID | None = None,
    policy_id: UUID | None = None,
    result: Result | None = None,
    category: Annotated[str | None, Query(max_length=50)] = None,
    history: bool = False,
) -> Select[Any]:
    """The current result for each asset and published policy, or with history=true every stored result."""
    query = (
        select(SecurityEvaluation, Asset.display_name, SecurityPolicy.name, PolicyVersion.version)
        .join(Asset, Asset.id == SecurityEvaluation.asset_id)
        .join(PolicyVersion, PolicyVersion.id == SecurityEvaluation.policy_version_id)
        .join(SecurityPolicy, SecurityPolicy.id == PolicyVersion.policy_id)
        .where(in_scope(principal, "evaluations:read", SecurityEvaluation.site_id))
        .order_by(
            SecurityEvaluation.evaluated_at.desc(), SecurityPolicy.name, Asset.display_name, SecurityEvaluation.id
        )
    )
    if not history:
        query = query.where(SecurityEvaluation.id.in_(latest_evaluations()))
    if q:
        query = query.where(
            or_(Asset.display_name.icontains(q, autoescape=True), SecurityPolicy.name.icontains(q, autoescape=True))
        )
    for column, value in (
        (SecurityEvaluation.site_id, site_id),
        (SecurityEvaluation.asset_id, asset_id),
        (SecurityPolicy.id, policy_id),
        (SecurityEvaluation.result, result),
        (SecurityPolicy.category, category),
    ):
        if value is not None:
            query = query.where(column == value)
    return query


@router.get("/security-evaluations", tags=["evaluations"])
def list_evaluations(
    query: Annotated[Select[Any], Depends(evaluation_query)], db: Db, paging: Pages
) -> Page[EvaluationOut]:
    rows, total = fetch_page(db, query, paging)
    items = [
        EvaluationOut.model_validate(e).model_copy(
            update={"asset_name": asset, "policy_name": policy, "policy_version": version}
        )
        for e, asset, policy, version in rows
    ]
    return _page(items, total, paging)


def get_analysis_queue() -> Callable[[UUID], None]:
    def enqueue(site_id: UUID) -> None:
        # Imported here so that the API does not need a broker to start.
        from app.worker import analyze_site

        try:
            analyze_site.apply_async(args=[str(site_id)], expires=120, retry=False)
        except OperationalError as exc:
            raise AppError(503, "queue_unavailable", "The job could not be started. Try again later.") from exc

    return enqueue


@router.post("/security-evaluations/run", status_code=202, tags=["evaluations"])
def run_evaluations(
    body: RunRequest,
    principal: CurrentPrincipal,
    db: Db,
    enqueue: Annotated[Callable[[UUID], None], Depends(get_analysis_queue)],
) -> RunResult:
    check_site(db, principal, body.site_id, "evaluations:run")
    # Each evaluation occupies a worker. Many requests would hold up synchronization and all other jobs.
    if db.scalar(
        select(AuditLog.id)
        .where(
            AuditLog.resource_type == "site",
            AuditLog.resource_id == body.site_id,
            AuditLog.action == "evaluations.requested",
            AuditLog.occurred_at > datetime.now(UTC) - REQUEST_INTERVAL,
        )
        .limit(1)
    ):
        raise AppError(409, "already_requested", "An evaluation was just requested. Wait two minutes.")
    enqueue(body.site_id)
    audit.record(
        db,
        organization_id=principal.user.organization_id,
        site_id=body.site_id,
        actor_id=principal.user.id,
        action="evaluations.requested",
        resource_type="site",
        resource_id=body.site_id,
    )
    db.commit()
    return RunResult(message="The evaluation was requested.")


# --- Vulnerabilities ---------------------------------------------------------

ReadVulnerabilities = Annotated[Principal, Depends(require_somewhere("vulnerabilities:read"))]


@router.get("/vulnerability-advisories", tags=["vulnerabilities"])
def list_advisories(
    principal: ReadVulnerabilities, db: Db, paging: Pages, q: Search = None, severity: Severity | None = None
) -> Page[AdvisoryOut]:
    """Published information. It says nothing about the assets of a site."""
    query = select(VulnerabilityAdvisory).order_by(
        VulnerabilityAdvisory.published_at.desc().nulls_last(), VulnerabilityAdvisory.id
    )
    if q:
        columns = (
            VulnerabilityAdvisory.advisory_identifier,
            VulnerabilityAdvisory.title,
            VulnerabilityAdvisory.product,
            VulnerabilityAdvisory.vendor,
        )
        query = query.where(or_(*(column.icontains(q, autoescape=True) for column in columns)))
    if severity:
        query = query.where(VulnerabilityAdvisory.severity == severity)
    rows, total = fetch_page(db, query, paging)
    return _page([AdvisoryOut.model_validate(a) for (a,) in rows], total, paging)


def _match_out(
    match: VulnerabilityMatch, advisory: VulnerabilityAdvisory, asset_name: str, site_id: UUID
) -> MatchOut:
    return MatchOut.model_validate(match).model_copy(
        update={"asset_name": asset_name, "site_id": site_id, "advisory": AdvisoryOut.model_validate(advisory)}
    )


def match_query(
    principal: ReadVulnerabilities,
    q: Search = None,
    site_id: UUID | None = None,
    asset_id: UUID | None = None,
    severity: Severity | None = None,
    match_status: Literal["not_rejected", "candidate", "confirmed", "rejected", "insufficient_evidence"] | None = None,
    first_seen_from: AwareDatetime | None = None,
    first_seen_before: AwareDatetime | None = None,
) -> Select[Any]:
    query = (
        select(VulnerabilityMatch, VulnerabilityAdvisory, Asset.display_name, Asset.site_id)
        .join(VulnerabilityAdvisory, VulnerabilityAdvisory.id == VulnerabilityMatch.advisory_id)
        .join(Asset, Asset.id == VulnerabilityMatch.asset_id)
        .where(in_scope(principal, "vulnerabilities:read", Asset.site_id))
        .order_by(VulnerabilityAdvisory.cvss_score.desc().nulls_last(), Asset.display_name, VulnerabilityMatch.id)
    )
    if q:
        columns = (Asset.display_name, VulnerabilityAdvisory.advisory_identifier, VulnerabilityAdvisory.title)
        query = query.where(or_(*(column.icontains(q, autoescape=True) for column in columns)))
    for column, value in (
        (Asset.site_id, site_id),
        (VulnerabilityMatch.asset_id, asset_id),
        (VulnerabilityAdvisory.severity, severity),
        (VulnerabilityMatch.match_status, None if match_status == "not_rejected" else match_status),
    ):
        if value is not None:
            query = query.where(column == value)
    if match_status == "not_rejected":
        query = query.where(VulnerabilityMatch.match_status != "rejected")
    if first_seen_from:
        query = query.where(VulnerabilityMatch.first_observed_at >= first_seen_from)
    if first_seen_before:
        query = query.where(VulnerabilityMatch.first_observed_at < first_seen_before)
    return query


@router.get("/vulnerability-matches", tags=["vulnerabilities"])
def list_matches(query: Annotated[Select[Any], Depends(match_query)], db: Db, paging: Pages) -> Page[MatchOut]:
    rows, total = fetch_page(db, query, paging)
    return _page([_match_out(*row) for row in rows], total, paging)


@router.patch("/vulnerability-matches/{match_id}", tags=["vulnerabilities"])
def review_match(match_id: UUID, body: MatchReview, principal: CurrentPrincipal, db: Db) -> MatchOut:
    """Confirming a match creates a finding."""
    asset = db.scalar(
        select(Asset)
        .join(VulnerabilityMatch, VulnerabilityMatch.asset_id == Asset.id)
        .join(Site, Site.id == Asset.site_id)
        .where(VulnerabilityMatch.id == match_id, Site.organization_id == principal.user.organization_id)
    )
    if asset is None:
        raise not_found("The match")
    authorize(db, principal, "vulnerabilities:review", asset.site_id)
    lock_site(db, asset.site_id)
    match = db.get_one(VulnerabilityMatch, match_id, populate_existing=True)
    vulnerabilities.review(db, principal.user, match, asset.site_id, body.match_status, datetime.now(UTC))
    db.commit()
    return _match_out(
        match, db.get_one(VulnerabilityAdvisory, match.advisory_id), asset.display_name, asset.site_id
    )
