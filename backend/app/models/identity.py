"""Module A: organization and identity (tables 01-07)."""

import uuid
from datetime import datetime

from sqlalchemy import ForeignKey, Index, UniqueConstraint, func, text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import (
    Base,
    Created,
    Identified,
    Json,
    Timestamps,
    actor,
    fk,
    flag,
    one_of,
    str20,
    str30,
    str50,
    str100,
    str150,
    str255,
)


class Organization(Identified, Timestamps, Base):
    __tablename__ = "organizations"
    __table_args__ = (one_of("status", ("active", "inactive")),)

    name: Mapped[str150]
    code: Mapped[str30] = mapped_column(unique=True)
    description: Mapped[str | None]
    status: Mapped[str20] = mapped_column(default="active", server_default="active")
    settings: Mapped[Json | None]


class Site(Identified, Timestamps, Base):
    __tablename__ = "sites"
    __table_args__ = (UniqueConstraint("organization_id", "code"), one_of("status", ("active", "inactive")))

    organization_id: Mapped[uuid.UUID] = fk("organizations", index=False)
    name: Mapped[str150]
    code: Mapped[str30]
    site_type: Mapped[str30 | None]
    address: Mapped[str | None]
    timezone: Mapped[str50 | None] = mapped_column(default="Asia/Riyadh", server_default="Asia/Riyadh")
    status: Mapped[str20] = mapped_column(default="active", server_default="active")


class User(Identified, Timestamps, Base):
    __tablename__ = "users"
    __table_args__ = (UniqueConstraint("identity_issuer", "identity_subject"),)

    organization_id: Mapped[uuid.UUID] = fk("organizations")
    identity_subject: Mapped[str255]
    identity_issuer: Mapped[str255]
    display_name: Mapped[str150 | None]
    email: Mapped[str255]
    department: Mapped[str100 | None]
    job_title: Mapped[str100 | None]
    is_active: Mapped[bool] = flag(True)
    last_login_at: Mapped[datetime | None]


class RolePermission(Created, Base):
    __tablename__ = "role_permissions"

    role_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("roles.id"), primary_key=True)
    permission_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("permissions.id"), primary_key=True, index=True
    )


class Permission(Identified, Base):
    __tablename__ = "permissions"

    code: Mapped[str100] = mapped_column(unique=True)
    module: Mapped[str100]
    action: Mapped[str50]
    description: Mapped[str | None]


class Role(Identified, Timestamps, Base):
    __tablename__ = "roles"
    __table_args__ = (UniqueConstraint("organization_id", "code"),)

    organization_id: Mapped[uuid.UUID] = fk("organizations", index=False)
    name: Mapped[str100]
    code: Mapped[str50]
    description: Mapped[str | None]
    is_system_role: Mapped[bool] = flag(False)

    permissions: Mapped[list[Permission]] = relationship(
        secondary="role_permissions", order_by=Permission.code
    )


class RoleAssignment(Identified, Base):
    __tablename__ = "role_assignments"
    __table_args__ = (
        Index(
            "uq_role_assignments_active",
            "user_id",
            "role_id",
            "site_id",
            unique=True,
            postgresql_where=text("is_active"),
            postgresql_nulls_not_distinct=True,
        ),
    )

    user_id: Mapped[uuid.UUID] = fk("users")
    role_id: Mapped[uuid.UUID] = fk("roles")
    # NULL means organization-wide; app.domain.permissions decides which roles may have it.
    site_id: Mapped[uuid.UUID | None] = fk("sites")
    granted_by: Mapped[uuid.UUID | None] = actor()
    granted_at: Mapped[datetime] = mapped_column(server_default=func.now())
    expires_at: Mapped[datetime | None]
    is_active: Mapped[bool] = flag(True)
