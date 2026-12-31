"""Organizations, sites, zones, assets, topology and evidence."""

from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Response
from sqlalchemy import Select, Text, cast, func, or_, select
from sqlalchemy.orm import aliased

from app.api.deps import Config, CurrentPrincipal, Db, Principal, require, require_somewhere
from app.api.inventory_schemas import (
    AssetCreate,
    AssetDetail,
    AssetOut,
    AssetUpdate,
    ComplianceOut,
    EventOut,
    EvidenceDetail,
    EvidenceOut,
    EvidenceSubmit,
    InterfaceOut,
    OrganizationOut,
    OrganizationUpdate,
    RelationshipOut,
    RelationshipReview,
    SiteCreate,
    SiteDetail,
    SiteUpdate,
    SnapshotOut,
    SoftwareOut,
    SourceOut,
    TopologyEdge,
    TopologyNode,
    TopologyOut,
    ZoneCreate,
    ZoneOut,
    ZoneUpdate,
)
from app.api.listing import Paging, audit_export, check_site, csv_response, export_rows, fetch_page, in_scope, load
from app.api.schemas import Page
from app.core.config import Settings
from app.core.errors import not_found
from app.domain.inventory import AssetType, Freshness, ManagementStatus, ZoneType, freshness
from app.models.identity import Organization, Site
from app.models.integrations import ConfigurationSnapshot, Evidence, Integration, SecurityEvent
from app.models.network import (
    Asset,
    AssetCompliance,
    AssetInterface,
    AssetRelationship,
    AssetSourceRecord,
    NetworkZone,
    SoftwareInventory,
)
from app.models.policies import SecurityEvaluation
from app.services import evidence as evidence_service
from app.services import inventory
from app.services.evaluations import latest_evaluations

router = APIRouter()
Pages = Annotated[Paging, Depends()]
Search = Annotated[str | None, Query(max_length=100)]

TOPOLOGY_LIMIT = 500


def _page(items: list[Any], total: int, paging: Paging) -> Any:
    return Page(items=items, total=total, limit=paging.limit, offset=paging.offset)


def _stale_after(settings: Settings) -> timedelta:
    return timedelta(hours=settings.stale_after_hours)


# --- Organizations and sites -------------------------------------------------


@router.get("/organizations", tags=["organizations"])
def list_organizations(
    principal: Annotated[Principal, Depends(require("organizations:read"))], db: Db
) -> list[OrganizationOut]:
    """Users only ever see their own organization."""
    organization = db.get_one(Organization, principal.user.organization_id)
    return [OrganizationOut.model_validate(organization)]


@router.patch("/organizations/{organization_id}", tags=["organizations"])
def update_organization(
    organization_id: UUID,
    body: OrganizationUpdate,
    principal: Annotated[Principal, Depends(require("organizations:manage"))],
    db: Db,
) -> OrganizationOut:
    if organization_id != principal.user.organization_id:
        raise not_found("The organization")
    organization = db.get_one(Organization, organization_id)
    inventory.update_organization(db, principal.user, organization, body.model_dump(exclude_unset=True))
    db.commit()
    return OrganizationOut.model_validate(organization)


@router.get("/sites", tags=["sites"])
def list_sites(
    principal: Annotated[Principal, Depends(require_somewhere("sites:read"))], db: Db
) -> list[SiteDetail]:
    sites = db.scalars(select(Site).where(in_scope(principal, "sites:read", Site.id)).order_by(Site.name))
    return [SiteDetail.model_validate(site) for site in sites]


ManageSites = Annotated[Principal, Depends(require("sites:manage"))]


@router.post("/sites", status_code=201, tags=["sites"])
def create_site(body: SiteCreate, principal: ManageSites, db: Db) -> SiteDetail:
    site = inventory.create_site(db, principal.user, body.model_dump())
    db.commit()
    return SiteDetail.model_validate(site)


@router.patch("/sites/{site_id}", tags=["sites"])
def update_site(site_id: UUID, body: SiteUpdate, principal: ManageSites, db: Db) -> SiteDetail:
    site = db.scalar(
        select(Site).where(Site.id == site_id, Site.organization_id == principal.user.organization_id)
    )
    if site is None:
        raise not_found("The site")
    inventory.update_site(db, principal.user, site, body.model_dump(exclude_unset=True))
    db.commit()
    return SiteDetail.model_validate(site)


# --- Zones -------------------------------------------------------------------

ReadZones = Annotated[Principal, Depends(require_somewhere("network_zones:read"))]


def _zone_query(
    principal: ReadZones,
    q: Search = None,
    site_id: UUID | None = None,
    zone_type: ZoneType | None = None,
    status: Literal["active", "retired"] | None = None,
) -> Select[Any]:
    query = select(NetworkZone).where(in_scope(principal, "network_zones:read", NetworkZone.site_id))
    if q:
        query = query.where(
            or_(
                NetworkZone.name.icontains(q, autoescape=True),
                NetworkZone.purpose.icontains(q, autoescape=True),
                cast(NetworkZone.subnet, Text).contains(q, autoescape=True),
            )
        )
    if site_id:
        query = query.where(NetworkZone.site_id == site_id)
    if zone_type:
        query = query.where(NetworkZone.zone_type == zone_type)
    if status:
        query = query.where(NetworkZone.status == status)
    return query


ZoneQuery = Annotated[Select[Any], Depends(_zone_query)]


@router.get("/network-zones", tags=["network zones"])
def list_zones(
    query: ZoneQuery, db: Db, paging: Pages, sort: Literal["name", "vlan_id", "zone_type"] = "name"
) -> Page[ZoneOut]:
    ordered = query.order_by(paging.sorted(getattr(NetworkZone, sort)), NetworkZone.id)
    rows, total = fetch_page(db, ordered, paging)
    return _page([ZoneOut.model_validate(zone) for (zone,) in rows], total, paging)


@router.get("/network-zones/export.csv", tags=["network zones"], response_class=Response)
def export_zones(query: ZoneQuery, principal: ReadZones, db: Db) -> Response:
    with_site = query.join(Site, Site.id == NetworkZone.site_id).add_columns(Site.name)
    rows = export_rows(db, with_site.order_by(Site.name, NetworkZone.name))
    audit_export(db, principal, "network_zone.exported", len(rows))
    return csv_response(
        "network-zones.csv",
        ["Site", "Name", "Type", "VLAN", "Subnet", "Gateway", "Trust level", "Status", "Purpose"],
        [
            (site, z.name, z.zone_type, z.vlan_id, z.subnet, z.gateway, z.trust_level, z.status, z.purpose)
            for z, site in rows
        ],
    )


@router.post("/network-zones", status_code=201, tags=["network zones"])
def create_zone(body: ZoneCreate, principal: CurrentPrincipal, db: Db) -> ZoneOut:
    check_site(db, principal, body.site_id, "network_zones:manage")
    zone = inventory.create_zone(db, principal.user, body.model_dump())
    db.commit()
    return ZoneOut.model_validate(zone)


@router.patch("/network-zones/{zone_id}", tags=["network zones"])
def update_zone(zone_id: UUID, body: ZoneUpdate, principal: CurrentPrincipal, db: Db) -> ZoneOut:
    zone = load(db, principal, NetworkZone, zone_id, "network_zones:manage", lock=True)
    inventory.update_zone(db, principal.user, zone, body.model_dump(exclude_unset=True))
    db.commit()
    return ZoneOut.model_validate(zone)


# --- Assets ------------------------------------------------------------------

ReadAssets = Annotated[Principal, Depends(require_somewhere("assets:read"))]


def asset_query(
    principal: ReadAssets,
    settings: Config,
    q: Search = None,
    site_id: UUID | None = None,
    zone_id: UUID | None = None,
    asset_type: AssetType | None = None,
    management_status: ManagementStatus | None = None,
    freshness: Freshness | None = None,
    in_use: bool = False,
    assessed: bool | None = None,
) -> Select[Any]:
    """assessed: whether at least one current policy evaluation has a clear result."""
    query = (
        select(Asset, NetworkZone.name.label("zone_name"))
        .outerjoin(NetworkZone, NetworkZone.id == Asset.zone_id)
        .where(in_scope(principal, "assets:read", Asset.site_id))
    )
    if q:
        text_columns = (Asset.display_name, Asset.hostname, Asset.serial_number, Asset.asset_tag, Asset.vendor)
        query = query.where(
            or_(
                *(column.icontains(q, autoescape=True) for column in text_columns),
                func.host(Asset.primary_ip, type_=Text).startswith(q, autoescape=True),
                cast(Asset.primary_mac, Text).contains(q.lower().replace("-", ":"), autoescape=True),
            )
        )
    for column, value in (
        (Asset.site_id, site_id),
        (Asset.zone_id, zone_id),
        (Asset.asset_type, asset_type),
    ):
        if value is not None:
            query = query.where(column == value)
    if management_status == "unknown":
        query = query.where(or_(Asset.management_status.is_(None), Asset.management_status == "unknown"))
    elif management_status:
        query = query.where(Asset.management_status == management_status)
    cutoff = datetime.now(UTC) - _stale_after(settings)
    if freshness == "unknown":
        query = query.where(Asset.last_seen_at.is_(None))
    elif freshness == "stale":
        query = query.where(Asset.last_seen_at < cutoff)
    elif freshness == "current":
        query = query.where(Asset.last_seen_at >= cutoff)
    if in_use:
        query = query.where(Asset.lifecycle_status.is_distinct_from("retired"))
    if assessed is not None:
        # The answer reveals something about evaluations, so it needs that permission too.
        query = query.where(in_scope(principal, "evaluations:read", Asset.site_id))
        clear = select(SecurityEvaluation.asset_id).where(
            SecurityEvaluation.id.in_(latest_evaluations()), SecurityEvaluation.result.in_(("pass", "fail"))
        )
        query = query.where(Asset.id.in_(clear) if assessed else Asset.id.not_in(clear))
    return query


AssetQuery = Annotated[Select[Any], Depends(asset_query)]


def _asset_out(asset: Asset, zone_name: str | None, settings: Settings) -> AssetOut:
    seen = freshness(asset.last_seen_at, datetime.now(UTC), _stale_after(settings))
    return AssetOut.model_validate(asset).model_copy(update={"zone_name": zone_name, "freshness": seen})


@router.get("/assets", tags=["assets"])
def list_assets(
    query: AssetQuery,
    db: Db,
    settings: Config,
    paging: Pages,
    sort: Literal["display_name", "asset_type", "primary_ip", "criticality", "last_seen_at"] = "display_name",
) -> Page[AssetOut]:
    ordered = query.order_by(paging.sorted(getattr(Asset, sort)), Asset.id)
    rows, total = fetch_page(db, ordered, paging)
    return _page([_asset_out(asset, zone, settings) for asset, zone in rows], total, paging)


# Declared before /assets/{asset_id}, which would otherwise match this path.
@router.get("/assets/export.csv", tags=["assets"], response_class=Response)
def export_assets(query: AssetQuery, principal: ReadAssets, db: Db, settings: Config) -> Response:
    ordered = query.join(Site, Site.id == Asset.site_id).add_columns(Site.name).order_by(Site.name, Asset.display_name)
    rows = export_rows(db, ordered)
    audit_export(db, principal, "asset.exported", len(rows))
    columns = (
        "display_name",
        "asset_type",
        "hostname",
        "primary_ip",
        "primary_mac",
        "vendor",
        "model",
        "serial_number",
        "operating_system",
        "os_version",
        "firmware_version",
        "criticality",
        "management_status",
        "last_seen_at",
        "freshness",
    )
    return csv_response(
        "assets.csv",
        ["site", "zone", *columns],
        [
            (site, zone, *(getattr(out, column) for column in columns))
            for asset, zone, site in rows
            for out in (_asset_out(asset, zone, settings),)
        ],
    )


@router.post("/assets", status_code=201, tags=["assets"])
def create_asset(body: AssetCreate, principal: CurrentPrincipal, db: Db, settings: Config) -> AssetOut:
    check_site(db, principal, body.site_id, "assets:manage")
    asset = inventory.create_asset(db, principal.user, body.model_dump())
    db.commit()
    return _asset_out(asset, _zone_name(db, asset), settings)


def _zone_name(db: Db, asset: Asset) -> str | None:
    return db.scalar(select(NetworkZone.name).where(NetworkZone.id == asset.zone_id)) if asset.zone_id else None


@router.get("/assets/{asset_id}", tags=["assets"])
def read_asset(asset_id: UUID, principal: CurrentPrincipal, db: Db, settings: Config) -> AssetDetail:
    asset = load(db, principal, Asset, asset_id, "assets:read")
    rows = db.execute(
        select(AssetSourceRecord, Integration.name, Integration.integration_type)
        .join(Integration, Integration.id == AssetSourceRecord.integration_id)
        .where(AssetSourceRecord.asset_id == asset.id)
        .order_by(Integration.name)
    )
    sources = [
        SourceOut(
            integration_name=name,
            integration_type=kind,
            external_id=record.external_id,
            match_confidence=record.match_confidence,
            observed_at=record.observed_at,
            last_synced_at=record.last_synced_at,
        )
        for record, name, kind in rows
    ]
    return AssetDetail(**_asset_out(asset, _zone_name(db, asset), settings).model_dump(), sources=sources)


@router.patch("/assets/{asset_id}", tags=["assets"])
def update_asset(
    asset_id: UUID, body: AssetUpdate, principal: CurrentPrincipal, db: Db, settings: Config
) -> AssetOut:
    asset = load(db, principal, Asset, asset_id, "assets:manage", lock=True)
    inventory.update_asset(db, principal.user, asset, body.model_dump(exclude_unset=True))
    db.commit()
    return _asset_out(asset, _zone_name(db, asset), settings)


def _asset_details(
    db: Db, principal: Principal, permission: str, model: Any, asset_id: UUID | None, latest: Any, paging: Paging
) -> tuple[list[Any], int]:
    """Rows of a table that belongs to assets, newest first."""
    query = (
        select(model)
        .join(Asset, Asset.id == model.asset_id)
        .where(in_scope(principal, permission, Asset.site_id))
        .order_by(latest.desc().nulls_last(), model.id)
    )
    if asset_id:
        query = query.where(model.asset_id == asset_id)
    rows, total = fetch_page(db, query, paging)
    return [record for (record,) in rows], total


@router.get("/asset-interfaces", tags=["assets"])
def list_interfaces(principal: ReadAssets, db: Db, paging: Pages, asset_id: UUID | None = None) -> Page[InterfaceOut]:
    rows, total = _asset_details(
        db, principal, "assets:read", AssetInterface, asset_id, AssetInterface.last_observed_at, paging
    )
    return _page([InterfaceOut.model_validate(r) for r in rows], total, paging)


@router.get("/software-inventory", tags=["assets"])
def list_software(principal: ReadAssets, db: Db, paging: Pages, asset_id: UUID | None = None) -> Page[SoftwareOut]:
    rows, total = _asset_details(
        db, principal, "assets:read", SoftwareInventory, asset_id, SoftwareInventory.last_observed_at, paging
    )
    return _page([SoftwareOut.model_validate(r) for r in rows], total, paging)


def compliance_query(
    principal: Annotated[Principal, Depends(require_somewhere("compliance:read"))],
    asset_id: UUID | None = None,
    site_id: UUID | None = None,
    compliance_status: Annotated[str | None, Query(max_length=30)] = None,
    q: Search = None,
) -> Select[Any]:
    """The latest report of each source for each asset. With asset_id, the whole history of that asset."""
    query = (
        select(AssetCompliance, Asset.display_name, Asset.site_id, Integration.name)
        .join(Asset, Asset.id == AssetCompliance.asset_id)
        .join(Integration, Integration.id == AssetCompliance.integration_id)
        .where(in_scope(principal, "compliance:read", Asset.site_id))
    )
    if asset_id:
        query = query.where(AssetCompliance.asset_id == asset_id).order_by(
            AssetCompliance.observed_at.desc().nulls_last(), AssetCompliance.id
        )
    else:
        latest = (
            select(AssetCompliance.id)
            .distinct(AssetCompliance.asset_id, AssetCompliance.integration_id)
            .order_by(
                AssetCompliance.asset_id,
                AssetCompliance.integration_id,
                AssetCompliance.observed_at.desc().nulls_last(),
            )
        )
        query = query.where(
            AssetCompliance.id.in_(latest), Asset.lifecycle_status.is_distinct_from("retired")
        ).order_by(Asset.display_name, Integration.name, AssetCompliance.id)
    if site_id:
        query = query.where(Asset.site_id == site_id)
    if compliance_status:
        query = query.where(AssetCompliance.compliance_status == compliance_status)
    if q:
        query = query.where(Asset.display_name.icontains(q, autoescape=True))
    return query


@router.get("/endpoint-compliance", tags=["assets"])
def list_compliance(
    query: Annotated[Select[Any], Depends(compliance_query)], db: Db, settings: Config, paging: Pages
) -> Page[ComplianceOut]:
    rows, total = fetch_page(db, query, paging)
    now = datetime.now(UTC)
    items = [
        ComplianceOut.model_validate(record).model_copy(
            update={
                "asset_name": asset_name,
                "site_id": asset_site,
                "source_name": source,
                "freshness": freshness(record.observed_at, now, _stale_after(settings)),
            }
        )
        for record, asset_name, asset_site, source in rows
    ]
    return _page(items, total, paging)


ReadEvidence = Annotated[Principal, Depends(require_somewhere("evidence:read"))]


@router.get("/configuration-snapshots", tags=["evidence"])
def list_snapshots(principal: ReadEvidence, db: Db, paging: Pages, asset_id: UUID | None = None) -> Page[SnapshotOut]:
    rows, total = _asset_details(
        db, principal, "evidence:read", ConfigurationSnapshot, asset_id, ConfigurationSnapshot.captured_at, paging
    )
    return _page([SnapshotOut.model_validate(r) for r in rows], total, paging)


@router.get("/security-events", tags=["security events"])
def list_events(
    principal: Annotated[Principal, Depends(require_somewhere("security_events:read"))],
    db: Db,
    paging: Pages,
    asset_id: UUID | None = None,
    site_id: UUID | None = None,
) -> Page[EventOut]:
    query = (
        select(SecurityEvent)
        .where(in_scope(principal, "security_events:read", SecurityEvent.site_id))
        .order_by(SecurityEvent.observed_at.desc().nulls_last(), SecurityEvent.id)
    )
    if asset_id:
        query = query.where(SecurityEvent.asset_id == asset_id)
    if site_id:
        query = query.where(SecurityEvent.site_id == site_id)
    rows, total = fetch_page(db, query, paging)
    return _page([EventOut.model_validate(e) for (e,) in rows], total, paging)


# --- Topology ----------------------------------------------------------------


@router.get("/asset-relationships", tags=["topology"])
def list_relationships(
    principal: Annotated[Principal, Depends(require_somewhere("topology:read"))],
    db: Db,
    paging: Pages,
    asset_id: UUID | None = None,
) -> Page[RelationshipOut]:
    query = (
        select(AssetRelationship)
        .where(in_scope(principal, "topology:read", AssetRelationship.site_id))
        .order_by(AssetRelationship.last_seen_at.desc().nulls_last(), AssetRelationship.id)
    )
    if asset_id:
        query = query.where(
            or_(
                AssetRelationship.source_asset_id == asset_id,
                AssetRelationship.destination_asset_id == asset_id,
            )
        )
    rows, total = fetch_page(db, query, paging)
    return _page([RelationshipOut.model_validate(r) for (r,) in rows], total, paging)


@router.patch("/asset-relationships/{relationship_id}", tags=["topology"])
def review_relationship(
    relationship_id: UUID, body: RelationshipReview, principal: CurrentPrincipal, db: Db
) -> RelationshipOut:
    relationship = load(db, principal, AssetRelationship, relationship_id, "topology:manage", lock=True)
    inventory.review_relationship(db, principal.user, relationship, body.verification_status)
    db.commit()
    return RelationshipOut.model_validate(relationship)


@router.get("/topology", tags=["topology"])
def read_topology(site_id: UUID, principal: CurrentPrincipal, db: Db, settings: Config) -> TopologyOut:
    """Devices and connections of one site. Rejected connections are left out."""
    check_site(db, principal, site_id, "topology:read")
    now = datetime.now(UTC)
    in_site = select(Asset, NetworkZone.name).outerjoin(NetworkZone, NetworkZone.id == Asset.zone_id).where(
        Asset.site_id == site_id, Asset.lifecycle_status.is_distinct_from("retired")
    )
    total = db.scalar(select(func.count()).select_from(in_site.subquery())) or 0

    linked = select(AssetRelationship.source_asset_id).where(AssetRelationship.site_id == site_id).union(
        select(AssetRelationship.destination_asset_id).where(AssetRelationship.site_id == site_id)
    )
    # Connected devices first: they matter most when there are too many to draw.
    nodes = [
        TopologyNode(
            id=asset.id,
            display_name=asset.display_name,
            asset_type=asset.asset_type,
            primary_ip=asset.primary_ip,
            availability_status=asset.availability_status,
            zone_name=zone,
            freshness=freshness(asset.last_seen_at, now, _stale_after(settings)),
        )
        for asset, zone in db.execute(
            in_site.order_by(Asset.id.in_(linked).desc(), Asset.display_name, Asset.id).limit(TOPOLOGY_LIMIT)
        )
    ]
    visible = {node.id for node in nodes}

    source_port, destination_port = aliased(AssetInterface), aliased(AssetInterface)
    edges, hidden = [], 0
    for relationship, port_a, port_b in db.execute(
        select(AssetRelationship, source_port.interface_name, destination_port.interface_name)
        .outerjoin(source_port, source_port.id == AssetRelationship.source_interface_id)
        .outerjoin(destination_port, destination_port.id == AssetRelationship.destination_interface_id)
        .where(AssetRelationship.site_id == site_id, AssetRelationship.verification_status != "rejected")
        .order_by(AssetRelationship.id)
    ):
        if {relationship.source_asset_id, relationship.destination_asset_id} <= visible:
            base = RelationshipOut.model_validate(relationship).model_dump()
            seen = freshness(relationship.last_seen_at, now, _stale_after(settings))
            edges.append(TopologyEdge(**base, source_port=port_a, destination_port=port_b, freshness=seen))
        else:
            hidden += 1
    return TopologyOut(nodes=nodes, edges=edges, total_assets=total, hidden_edges=hidden)


# --- Evidence ----------------------------------------------------------------


@router.get("/evidence", tags=["evidence"])
def list_evidence(
    principal: ReadEvidence,
    db: Db,
    paging: Pages,
    asset_id: UUID | None = None,
    site_id: UUID | None = None,
    evidence_type: Annotated[str | None, Query(max_length=50)] = None,
) -> Page[EvidenceOut]:
    query = (
        select(Evidence)
        .where(in_scope(principal, "evidence:read", Evidence.site_id))
        .order_by(Evidence.collected_at.desc(), Evidence.id)
    )
    if asset_id:
        query = query.where(Evidence.asset_id == asset_id)
    if site_id:
        query = query.where(Evidence.site_id == site_id)
    if evidence_type:
        query = query.where(Evidence.evidence_type == evidence_type)
    rows, total = fetch_page(db, query, paging)
    return _page([EvidenceOut.model_validate(e) for (e,) in rows], total, paging)


@router.get("/evidence/{evidence_id}", tags=["evidence"])
def read_evidence(evidence_id: UUID, principal: CurrentPrincipal, db: Db) -> EvidenceDetail:
    return EvidenceDetail.model_validate(load(db, principal, Evidence, evidence_id, "evidence:read"))


@router.post("/evidence", status_code=201, tags=["evidence"])
def submit_evidence(body: EvidenceSubmit, principal: CurrentPrincipal, db: Db) -> EvidenceDetail:
    check_site(db, principal, body.site_id, "evidence:submit")
    evidence = evidence_service.submit(db, principal.user, **body.model_dump())
    db.commit()
    return EvidenceDetail.model_validate(evidence)
