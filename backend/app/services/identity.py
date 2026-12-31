"""Users, roles and role assignments. Functions flush but never commit."""

from collections.abc import Iterable
from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy import func, or_, select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.errors import AppError, not_found
from app.domain.access import Access
from app.domain.permissions import (
    ADMINISTRATOR,
    DEFAULT_ROLES,
    MODULES,
    RESTRICTED_PERMISSIONS,
    may_be_organization_wide,
)
from app.models.identity import Organization, Permission, Role, RoleAssignment, RolePermission, Site, User
from app.services import audit


def _now() -> datetime:
    return datetime.now(UTC)


def _not_expired():
    return or_(RoleAssignment.expires_at.is_(None), RoleAssignment.expires_at > func.now())


def get_organization(db: Session, code: str) -> Organization:
    organization = db.scalar(select(Organization).where(Organization.code == code))
    if organization is None or organization.status != "active":
        raise AppError(503, "not_initialized", "The organization is not set up. Run the init-org command.")
    return organization


# --- Reference data ----------------------------------------------------------


def sync_reference_data(db: Session, organization: Organization) -> None:
    """Make permissions and built-in roles match app.domain.permissions. Safe to repeat."""
    for module, actions in MODULES.items():
        for action in actions:
            db.execute(
                insert(Permission)
                .values(code=f"{module}:{action}", module=module, action=action)
                .on_conflict_do_nothing(index_elements=["code"])
            )
    permissions = {p.code: p for p in db.scalars(select(Permission))}

    existing = {r.code: r for r in db.scalars(select(Role).where(Role.organization_id == organization.id))}
    for code, definition in DEFAULT_ROLES.items():
        role = existing.get(code)
        if role is None:
            role = Role(organization_id=organization.id, code=code)
            db.add(role)
        elif not role.is_system_role:
            raise AppError(409, "role_code_conflict", f"A custom role already uses the code '{code}'.")
        role.name = definition.name
        role.description = definition.description
        role.is_system_role = True
        role.permissions = [permissions[p] for p in sorted(definition.permissions)]
    db.flush()


# --- Access ------------------------------------------------------------------


def load_access(db: Session, user: User) -> Access:
    rows = db.execute(
        select(RoleAssignment.site_id, Role.code, Role.is_system_role, Permission.code)
        .join(Role, Role.id == RoleAssignment.role_id)
        .join(RolePermission, RolePermission.role_id == Role.id)
        .join(Permission, Permission.id == RolePermission.permission_id)
        .outerjoin(Site, Site.id == RoleAssignment.site_id)
        .where(
            RoleAssignment.user_id == user.id,
            RoleAssignment.is_active,
            _not_expired(),
            Role.organization_id == user.organization_id,
            or_(
                RoleAssignment.site_id.is_(None),
                (Site.organization_id == user.organization_id) & (Site.status == "active"),
            ),
        )
    )
    return Access.from_grants(
        (site_id, permission)
        for site_id, role_code, is_system, permission in rows
        # Checked again here, in case a row was written outside this service.
        if site_id is not None or may_be_organization_wide(role_code, is_system)
    )


def accessible_sites(db: Session, user: User, access: Access) -> list[Site]:
    query = select(Site).where(Site.organization_id == user.organization_id, Site.status == "active")
    if not access.organization_wide:
        query = query.where(Site.id.in_(list(access.by_site)))
    return list(db.scalars(query.order_by(Site.name)))


# --- Users -------------------------------------------------------------------


def sign_in(
    db: Session, organization: Organization, *, issuer: str, subject: str, email: str, name: str | None
) -> User:
    """Create the profile on first sign-in. A new user has no roles, so no access."""
    match = (User.identity_issuer == issuer) & (User.identity_subject == subject)
    created = db.scalar(
        insert(User)
        .values(
            organization_id=organization.id, identity_issuer=issuer, identity_subject=subject, email=email[:255]
        )
        .on_conflict_do_nothing(index_elements=["identity_issuer", "identity_subject"])
        .returning(User.id)
    )
    user = db.scalars(select(User).where(match)).one()
    if user.organization_id != organization.id:
        raise AppError(403, "account_unavailable", "This account cannot sign in.")
    if not user.is_active:
        audit.record(
            db,
            organization_id=organization.id,
            actor_id=user.id,
            action="auth.login",
            resource_type="user",
            resource_id=user.id,
            result="denied",
        )
        db.commit()  # keep the record although the request fails
        raise AppError(403, "account_unavailable", "This account cannot sign in.")

    user.email = email[:255]
    user.display_name = name[:150] if name else user.display_name
    user.last_login_at = _now()
    if created:
        audit.record(
            db,
            organization_id=organization.id,
            actor_id=user.id,
            action="user.provisioned",
            resource_type="user",
            resource_id=user.id,
        )
    audit.record(
        db,
        organization_id=organization.id,
        actor_id=user.id,
        action="auth.login",
        resource_type="user",
        resource_id=user.id,
    )
    db.flush()
    return user


def get_user(db: Session, organization_id: UUID, user_id: UUID) -> User:
    user = db.scalar(select(User).where(User.id == user_id, User.organization_id == organization_id))
    if user is None:
        raise not_found("The user")
    return user


def _keep_one_administrator(db: Session, organization_id: UUID, *, without_user: UUID) -> None:
    """Locks the administrator role first, so two parallel requests cannot remove the last two."""
    role_id = db.scalar(
        select(Role.id)
        .where(Role.organization_id == organization_id, Role.code == ADMINISTRATOR, Role.is_system_role)
        .with_for_update()
    )
    others = db.scalar(
        select(func.count())
        .select_from(RoleAssignment)
        .join(User, User.id == RoleAssignment.user_id)
        .where(
            RoleAssignment.role_id == role_id,
            RoleAssignment.site_id.is_(None),
            RoleAssignment.is_active,
            # A temporary administrator does not count: the organization would end up with none.
            RoleAssignment.expires_at.is_(None),
            User.is_active,
            User.id != without_user,
        )
    )
    if not others:
        raise AppError(
            409, "last_administrator", "At least one other permanent, active administrator must remain."
        )


def _is_administrator(db: Session, user_id: UUID) -> bool:
    return bool(
        db.scalar(
            select(func.count())
            .select_from(RoleAssignment)
            .join(Role, Role.id == RoleAssignment.role_id)
            .where(
                RoleAssignment.user_id == user_id,
                RoleAssignment.is_active,
                RoleAssignment.site_id.is_(None),
                Role.code == ADMINISTRATOR,
                Role.is_system_role,
            )
        )
    )


def set_user_active(db: Session, actor: User, user_id: UUID, is_active: bool) -> User:
    user = get_user(db, actor.organization_id, user_id)
    if user.is_active == is_active:
        return user
    if user.id == actor.id:
        raise AppError(409, "own_account", "You cannot change the status of your own account.")
    if not is_active and _is_administrator(db, user.id):
        _keep_one_administrator(db, actor.organization_id, without_user=user.id)
    user.is_active = is_active
    audit.record(
        db,
        organization_id=actor.organization_id,
        actor_id=actor.id,
        action="user.activated" if is_active else "user.deactivated",
        resource_type="user",
        resource_id=user.id,
        previous={"is_active": not is_active},
        new={"is_active": is_active},
    )
    db.flush()
    return user


# --- Roles -------------------------------------------------------------------


def _resolve_permissions(db: Session, codes: Iterable[str]) -> list[Permission]:
    wanted = set(codes)
    if restricted := wanted & RESTRICTED_PERMISSIONS:
        raise AppError(
            422, "restricted_permission", f"Custom roles cannot contain: {', '.join(sorted(restricted))}."
        )
    found = list(db.scalars(select(Permission).where(Permission.code.in_(wanted))))
    if unknown := wanted - {p.code for p in found}:
        raise AppError(422, "unknown_permission", f"Unknown permissions: {', '.join(sorted(unknown))}.")
    return found


def create_role(
    db: Session, actor: User, *, code: str, name: str, description: str | None, permissions: list[str]
) -> Role:
    if code in DEFAULT_ROLES:
        raise AppError(409, "role_exists", "A role with this code already exists.")
    role = Role(
        organization_id=actor.organization_id,
        code=code,
        name=name,
        description=description,
        is_system_role=False,
        permissions=_resolve_permissions(db, permissions),
    )
    try:
        with db.begin_nested():
            db.add(role)
            db.flush()
    except IntegrityError as exc:
        raise AppError(409, "role_exists", "A role with this code already exists.") from exc
    audit.record(
        db,
        organization_id=actor.organization_id,
        actor_id=actor.id,
        action="role.created",
        resource_type="role",
        resource_id=role.id,
        new={"code": code, "name": name, "permissions": sorted(permissions)},
    )
    return role


def set_role_permissions(db: Session, actor: User, role_id: UUID, codes: list[str]) -> Role:
    role = db.scalar(
        select(Role).where(Role.id == role_id, Role.organization_id == actor.organization_id).with_for_update()
    )
    if role is None:
        raise not_found("The role")
    if role.is_system_role:
        raise AppError(409, "system_role", "Built-in roles cannot be changed. Create a custom role instead.")
    if db.scalar(
        select(RoleAssignment.id)
        .where(RoleAssignment.role_id == role.id, RoleAssignment.user_id == actor.id, RoleAssignment.is_active)
        .limit(1)
    ):
        raise AppError(409, "own_account", "You have this role yourself. Another administrator must change it.")
    permissions = _resolve_permissions(db, codes)
    previous = sorted(p.code for p in role.permissions)
    role.permissions = permissions
    audit.record(
        db,
        organization_id=actor.organization_id,
        actor_id=actor.id,
        action="role.permissions_changed",
        resource_type="role",
        resource_id=role.id,
        previous={"permissions": previous},
        new={"permissions": sorted(set(codes))},
    )
    db.flush()
    return role


# --- Role assignments --------------------------------------------------------


def grant_role(
    db: Session,
    organization_id: UUID,
    *,
    actor_id: UUID | None,
    user_id: UUID,
    role_id: UUID,
    site_id: UUID | None,
    expires_at: datetime | None = None,
) -> RoleAssignment:
    """actor_id is None only for the operator command that creates the first administrator."""
    user = get_user(db, organization_id, user_id)
    if actor_id == user.id:
        raise AppError(409, "own_account", "You cannot grant roles to yourself.")
    if not user.is_active:
        raise AppError(409, "user_inactive", "Activate the user before granting a role.")
    role = db.scalar(select(Role).where(Role.id == role_id, Role.organization_id == organization_id))
    if role is None:
        raise not_found("The role")
    if site_id is None:
        if not may_be_organization_wide(role.code, role.is_system_role):
            raise AppError(422, "site_required", "This role must be granted for a specific site.")
    elif not db.scalar(
        select(Site.id).where(
            Site.id == site_id, Site.organization_id == organization_id, Site.status == "active"
        )
    ):
        raise not_found("The site")
    if expires_at is not None and expires_at <= _now():
        raise AppError(422, "invalid_expiry", "The expiry must be in the future.")

    # An expired row that the cleanup job has not processed yet must not block a new grant.
    db.execute(
        update(RoleAssignment)
        .where(
            RoleAssignment.user_id == user.id,
            RoleAssignment.role_id == role.id,
            RoleAssignment.is_active,
            RoleAssignment.expires_at <= func.now(),
        )
        .values(is_active=False)
    )
    assignment = RoleAssignment(
        user_id=user.id, role_id=role.id, site_id=site_id, granted_by=actor_id, expires_at=expires_at
    )
    try:
        with db.begin_nested():
            db.add(assignment)
            db.flush()
    except IntegrityError as exc:
        raise AppError(409, "already_granted", "The user already has this role for this scope.") from exc
    audit.record(
        db,
        organization_id=organization_id,
        site_id=site_id,
        actor_id=actor_id,
        action="role_assignment.granted",
        resource_type="role_assignment",
        resource_id=assignment.id,
        new={"user_id": user.id, "role": role.code, "expires_at": expires_at},
    )
    return assignment


def revoke_assignment(db: Session, actor: User, assignment_id: UUID) -> None:
    row = db.execute(
        select(RoleAssignment, Role)
        .join(Role, Role.id == RoleAssignment.role_id)
        .where(
            RoleAssignment.id == assignment_id,
            RoleAssignment.is_active,
            Role.organization_id == actor.organization_id,
        )
    ).one_or_none()
    if row is None:
        raise not_found("The role assignment")
    assignment, role = row
    if role.code == ADMINISTRATOR and role.is_system_role and assignment.site_id is None:
        _keep_one_administrator(db, actor.organization_id, without_user=assignment.user_id)
    assignment.is_active = False
    audit.record(
        db,
        organization_id=actor.organization_id,
        site_id=assignment.site_id,
        actor_id=actor.id,
        action="role_assignment.revoked",
        resource_type="role_assignment",
        resource_id=assignment.id,
        previous={"user_id": assignment.user_id, "role": role.code},
    )
    db.flush()


def expire_assignments(db: Session, limit: int = 500) -> int:
    """Close assignments past their expiry. Access already ended at the expiry time itself."""
    rows = db.execute(
        select(RoleAssignment, User.organization_id)
        .join(User, User.id == RoleAssignment.user_id)
        .where(RoleAssignment.is_active, RoleAssignment.expires_at <= func.now())
        .limit(limit)
        .with_for_update(of=RoleAssignment, skip_locked=True)
    ).all()
    for assignment, organization_id in rows:
        assignment.is_active = False
        audit.record(
            db,
            organization_id=organization_id,
            site_id=assignment.site_id,
            action="role_assignment.expired",
            resource_type="role_assignment",
            resource_id=assignment.id,
            previous={"user_id": assignment.user_id, "expires_at": assignment.expires_at},
        )
    db.flush()
    return len(rows)
