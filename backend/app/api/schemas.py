from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field


class Out(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class In(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class Page[T](BaseModel):
    items: list[T]
    total: int
    limit: int
    offset: int


class AuthConfig(BaseModel):
    mode: Literal["entra", "dev"]


class DevLogin(In):
    email: Annotated[str, Field(max_length=255)]


class SiteOut(Out):
    id: UUID
    code: str
    name: str
    timezone: str | None


class UserOut(Out):
    id: UUID
    display_name: str | None
    email: str
    department: str | None
    job_title: str | None
    is_active: bool
    last_login_at: datetime | None
    created_at: datetime


class SitePermissions(BaseModel):
    site_id: UUID
    permissions: list[str]


class MeOut(BaseModel):
    user: UserOut
    sites: list[SiteOut]
    organization_permissions: list[str]
    site_permissions: list[SitePermissions]
    csrf_token: str


class LogoutOut(BaseModel):
    redirect_url: str


class UserUpdate(In):
    is_active: bool


class PermissionOut(Out):
    code: str
    module: str
    action: str
    restricted: bool


class RoleOut(BaseModel):
    id: UUID
    code: str
    name: str
    description: str | None
    is_system_role: bool
    organization_wide: bool
    permissions: list[str]


PermissionCodes = Annotated[list[Annotated[str, Field(max_length=100)]], Field(max_length=200)]


class RoleCreate(In):
    code: Annotated[str, Field(pattern=r"^[a-z][a-z0-9_]{2,49}$")]
    name: Annotated[str, Field(min_length=1, max_length=100)]
    description: Annotated[str | None, Field(max_length=500)] = None
    permissions: PermissionCodes = []


class RolePermissionsUpdate(In):
    permissions: PermissionCodes


class AssignmentCreate(In):
    role_id: UUID
    site_id: UUID | None = None
    expires_at: AwareDatetime | None = None


class AssignmentOut(BaseModel):
    id: UUID
    role_id: UUID
    role_name: str
    site_id: UUID | None
    site_name: str | None
    granted_at: datetime
    expires_at: datetime | None
