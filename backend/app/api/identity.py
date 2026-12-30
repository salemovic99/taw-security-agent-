"""Users, roles, permissions and role assignments."""

from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, or_, select
from sqlalchemy.orm import selectinload

from app.api.deps import Db, Principal, require
from app.api.schemas import (
    AssignmentCreate,
    AssignmentOut,
    Page,
    PermissionOut,
    RoleCreate,
    RoleOut,
    RolePermissionsUpdate,
    UserOut,
    UserUpdate,
)
from app.domain.permissions import RESTRICTED_PERMISSIONS, may_be_organization_wide
from app.models.identity import Permission, Role, RoleAssignment, Site, User
from app.services import identity

router = APIRouter()

ReadUsers = Annotated[Principal, Depends(require("users:read"))]
ManageUsers = Annotated[Principal, Depends(require("users:manage"))]
ReadRoles = Annotated[Principal, Depends(require("roles:read"))]
ManageRoles = Annotated[Principal, Depends(require("roles:manage"))]
ManageAssignments = Annotated[Principal, Depends(require("role_assignments:manage"))]

_USER_SORT = {
    "display_name": User.display_name,
    "email": User.email,
    "last_login_at": User.last_login_at,
    "created_at": User.created_at,
}


def _role_out(role: Role) -> RoleOut:
    return RoleOut(
        id=role.id,
        code=role.code,
        name=role.name,
        description=role.description,
        is_system_role=role.is_system_role,
        organization_wide=may_be_organization_wide(role.code, role.is_system_role),
        permissions=[p.code for p in role.permissions],
    )


@router.get("/users", tags=["users"])
def list_users(
    principal: ReadUsers,
    db: Db,
    q: Annotated[str | None, Query(max_length=100)] = None,
    is_active: bool | None = None,
    sort: Literal["display_name", "email", "last_login_at", "created_at"] = "display_name",
    order: Literal["asc", "desc"] = "asc",
    limit: Annotated[int, Query(ge=1, le=100)] = 25,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> Page[UserOut]:
    conditions = [User.organization_id == principal.user.organization_id]
    if q:
        conditions.append(
            or_(User.display_name.icontains(q, autoescape=True), User.email.icontains(q, autoescape=True))
        )
    if is_active is not None:
        conditions.append(User.is_active == is_active)
    column = _USER_SORT[sort]
    ordering = (column.desc() if order == "desc" else column.asc()).nulls_last()
    total = db.scalar(select(func.count()).select_from(User).where(*conditions)) or 0
    users = db.scalars(select(User).where(*conditions).order_by(ordering, User.id).limit(limit).offset(offset))
    return Page(items=[UserOut.model_validate(u) for u in users], total=total, limit=limit, offset=offset)


@router.get("/users/{user_id}", tags=["users"])
def read_user(user_id: UUID, principal: ReadUsers, db: Db) -> UserOut:
    return UserOut.model_validate(identity.get_user(db, principal.user.organization_id, user_id))


@router.patch("/users/{user_id}", tags=["users"])
def update_user(user_id: UUID, body: UserUpdate, principal: ManageUsers, db: Db) -> UserOut:
    user = identity.set_user_active(db, principal.user, user_id, body.is_active)
    db.commit()
    return UserOut.model_validate(user)


def _assignments(db: Db, *conditions) -> list[AssignmentOut]:
    rows = db.execute(
        select(RoleAssignment, Role.name, Site.name)
        .join(Role, Role.id == RoleAssignment.role_id)
        .outerjoin(Site, Site.id == RoleAssignment.site_id)
        .where(
            RoleAssignment.is_active,
            or_(RoleAssignment.expires_at.is_(None), RoleAssignment.expires_at > func.now()),
            *conditions,
        )
        .order_by(Role.name, RoleAssignment.id)
    )
    return [
        AssignmentOut(
            id=a.id,
            role_id=a.role_id,
            role_name=role_name,
            site_id=a.site_id,
            site_name=site_name,
            granted_at=a.granted_at,
            expires_at=a.expires_at,
        )
        for a, role_name, site_name in rows
    ]


@router.get("/users/{user_id}/role-assignments", tags=["users"])
def list_assignments(user_id: UUID, principal: ReadUsers, db: Db) -> list[AssignmentOut]:
    user = identity.get_user(db, principal.user.organization_id, user_id)
    return _assignments(db, RoleAssignment.user_id == user.id)


@router.post("/users/{user_id}/role-assignments", status_code=201, tags=["users"])
def grant_role(user_id: UUID, body: AssignmentCreate, principal: ManageAssignments, db: Db) -> AssignmentOut:
    assignment = identity.grant_role(
        db,
        principal.user.organization_id,
        actor_id=principal.user.id,
        user_id=user_id,
        role_id=body.role_id,
        site_id=body.site_id,
        expires_at=body.expires_at,
    )
    result = _assignments(db, RoleAssignment.id == assignment.id)[0]
    db.commit()
    return result


@router.delete("/role-assignments/{assignment_id}", status_code=204, tags=["users"])
def revoke_role(assignment_id: UUID, principal: ManageAssignments, db: Db) -> None:
    identity.revoke_assignment(db, principal.user, assignment_id)
    db.commit()


@router.get("/roles", tags=["roles"])
def list_roles(principal: ReadRoles, db: Db) -> list[RoleOut]:
    roles = db.scalars(
        select(Role)
        .where(Role.organization_id == principal.user.organization_id)
        .options(selectinload(Role.permissions))
        .order_by(Role.is_system_role.desc(), Role.name)
    )
    return [_role_out(role) for role in roles]


@router.post("/roles", status_code=201, tags=["roles"])
def create_role(body: RoleCreate, principal: ManageRoles, db: Db) -> RoleOut:
    role = identity.create_role(db, principal.user, **body.model_dump())
    db.commit()
    return _role_out(role)


@router.put("/roles/{role_id}/permissions", tags=["roles"])
def update_role_permissions(
    role_id: UUID, body: RolePermissionsUpdate, principal: ManageRoles, db: Db
) -> RoleOut:
    role = identity.set_role_permissions(db, principal.user, role_id, body.permissions)
    db.commit()
    return _role_out(role)


@router.get("/permissions", tags=["roles"])
def list_permissions(principal: ReadRoles, db: Db) -> list[PermissionOut]:
    return [
        PermissionOut(code=p.code, module=p.module, action=p.action, restricted=p.code in RESTRICTED_PERMISSIONS)
        for p in db.scalars(select(Permission).order_by(Permission.code))
    ]
