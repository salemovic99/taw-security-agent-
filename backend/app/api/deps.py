"""Authentication and authorization dependencies."""

import hmac
from collections.abc import Callable
from dataclasses import dataclass
from typing import Annotated
from uuid import UUID

from fastapi import Depends, Request
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.errors import AppError
from app.db.session import get_db
from app.domain.access import Access
from app.models.identity import User
from app.services import audit, identity
from app.services.sessions import SessionStore, get_session_store

DEV_ISSUER = "urn:taw-guardian:dev"
CSRF_HEADER = "X-CSRF-Token"
_SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}

Db = Annotated[Session, Depends(get_db)]
Config = Annotated[Settings, Depends(get_settings)]
Sessions = Annotated[SessionStore, Depends(get_session_store)]


def session_cookie(settings: Settings) -> str:
    # The __Host- prefix makes browsers insist on Secure, Path=/ and no Domain.
    return "__Host-taw_session" if settings.secure_cookies else "taw_session"


@dataclass(frozen=True)
class Principal:
    user: User
    access: Access
    csrf_token: str
    session_token: str


def get_principal(request: Request, db: Db, settings: Config, sessions: Sessions) -> Principal:
    unauthenticated = AppError(401, "not_authenticated", "Sign in to continue.")
    token = request.cookies.get(session_cookie(settings))
    session = sessions.get(token) if token else None
    if token is None or session is None:
        raise unauthenticated

    # Read on every request, so deactivation and role changes apply immediately.
    user = db.get(User, session.user_uuid)
    if user is None or not user.is_active or (settings.auth_mode == "entra" and user.identity_issuer == DEV_ISSUER):
        sessions.delete(token)
        raise unauthenticated

    if request.method not in _SAFE_METHODS:
        supplied = request.headers.get(CSRF_HEADER, "")
        if not hmac.compare_digest(supplied.encode(), session.csrf_token.encode()):
            raise AppError(403, "csrf_failed", "The request could not be verified. Reload the page.")

    return Principal(user, identity.load_access(db, user), session.csrf_token, token)


CurrentPrincipal = Annotated[Principal, Depends(get_principal)]


def authorize(db: Session, principal: Principal, permission: str, site_id: UUID | None = None) -> None:
    """Raise unless allowed. Pass the site of the record for anything that belongs to a site."""
    if principal.access.allows(permission, site_id):
        return
    db.rollback()
    audit.record(
        db,
        organization_id=principal.user.organization_id,
        site_id=site_id,
        actor_id=principal.user.id,
        action="access.denied",
        result="denied",
        new={"permission": permission},
    )
    db.commit()
    raise AppError(403, "forbidden", "You do not have permission to do this.")


def require(permission: str) -> Callable[..., Principal]:
    """Dependency for endpoints that need an organization-wide permission."""

    def dependency(principal: CurrentPrincipal, db: Db) -> Principal:
        authorize(db, principal, permission)
        return principal

    return dependency
