"""Sign-in, sign-out and the current user."""

import hmac
import logging
import re
import secrets

from fastapi import APIRouter, Request, Response
from fastapi.responses import RedirectResponse
from sqlalchemy import select

from app.api.deps import DEV_ISSUER, Config, CurrentPrincipal, Db, Sessions, session_cookie
from app.api.schemas import AuthConfig, DevLogin, LogoutOut, MeOut, SiteOut, SitePermissions, UserOut
from app.core.config import Settings
from app.core.errors import AppError, not_found
from app.models.identity import User
from app.services import audit, identity
from app.services.oidc import OidcError, get_entra_client
from app.services.sessions import LOGIN_FLOW_SECONDS, LoginFlow

router = APIRouter(prefix="/auth", tags=["auth"])
dev_router = APIRouter(prefix="/auth", tags=["auth (development only)"])
logger = logging.getLogger("taw.auth")

FLOW_COOKIE = "taw_login"
FLOW_PATH = "/api/v1/auth"
_LOCAL_PATH = re.compile(r"/(?![/\\])[^\\\x00-\x20\x7f]*")


def safe_next(path: str | None) -> str:
    """Only paths on this site, so sign-in cannot be used as an open redirect."""
    return path if path and len(path) <= 500 and _LOCAL_PATH.fullmatch(path) else "/"


def _set_session_cookie(response: Response, settings: Settings, token: str) -> None:
    response.set_cookie(
        session_cookie(settings),
        token,
        max_age=settings.session_absolute_hours * 3600,
        path="/",
        secure=settings.secure_cookies,
        httponly=True,
        samesite="lax",
    )


@router.get("/config")
def auth_config(settings: Config) -> AuthConfig:
    return AuthConfig(mode=settings.auth_mode)


@router.get("/login", status_code=302, response_class=RedirectResponse)
def login(settings: Config, sessions: Sessions, next: str | None = None) -> RedirectResponse:
    if settings.auth_mode != "entra":
        raise not_found("Microsoft sign-in")
    state, binding = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    flow = LoginFlow(secrets.token_urlsafe(32), secrets.token_urlsafe(64), binding, safe_next(next))
    sessions.save_flow(state, flow)
    response = RedirectResponse(
        get_entra_client().authorization_url(state, flow.nonce, flow.code_verifier), status_code=302
    )
    response.set_cookie(
        FLOW_COOKIE,
        binding,
        max_age=LOGIN_FLOW_SECONDS,
        path=FLOW_PATH,
        secure=settings.secure_cookies,
        httponly=True,
        samesite="lax",
    )
    return response


@router.get("/callback", status_code=302, response_class=RedirectResponse)
def callback(
    request: Request,
    db: Db,
    settings: Config,
    sessions: Sessions,
    state: str = "",
    code: str = "",
    error: str = "",
) -> RedirectResponse:
    if settings.auth_mode != "entra":
        raise not_found("Microsoft sign-in")

    def failed(reason: str) -> RedirectResponse:
        response = RedirectResponse(f"/login?error={reason}", status_code=302)
        response.delete_cookie(FLOW_COOKIE, path=FLOW_PATH)
        return response

    flow = sessions.take_flow(state) if state else None
    binding = request.cookies.get(FLOW_COOKIE, "")
    # The cookie proves that the browser finishing the sign-in is the one that started it.
    if flow is None or not hmac.compare_digest(binding.encode(), flow.browser_binding.encode()):
        return failed("expired")
    if error or not code:
        return failed("cancelled")

    client = get_entra_client()
    try:
        claims = client.exchange_code(code, flow.code_verifier, flow.nonce)
    except OidcError as exc:
        logger.warning("Sign-in failed: %s", exc)
        return failed("failed")
    email = claims.get("email") or claims.get("preferred_username")
    if not email:
        logger.warning("Sign-in failed: the ID token has no email or preferred_username claim")
        return failed("failed")

    try:
        organization = identity.get_organization(db, settings.organization_code)
        user = identity.sign_in(
            db,
            organization,
            issuer=client.issuer,
            subject=claims["sub"],
            email=str(email),
            name=claims.get("name"),
        )
    except AppError as exc:
        return failed(exc.code)
    db.commit()

    response = RedirectResponse(flow.next_path, status_code=302)
    response.delete_cookie(FLOW_COOKIE, path=FLOW_PATH)
    # Always a new identifier, never one supplied by the browser (session fixation).
    _set_session_cookie(response, settings, sessions.create(user.id))
    return response


@dev_router.post("/dev-login", status_code=204)
def dev_login(body: DevLogin, response: Response, db: Db, settings: Config, sessions: Sessions) -> None:
    """Sign in as a synthetic user. This route is not registered when AUTH_MODE is entra."""
    subject = db.scalar(
        select(User.identity_subject).where(User.identity_issuer == DEV_ISSUER, User.email == body.email)
    )
    if subject is None:
        raise not_found("The synthetic user")
    organization = identity.get_organization(db, settings.organization_code)
    user = identity.sign_in(
        db, organization, issuer=DEV_ISSUER, subject=subject, email=body.email, name=None
    )
    db.commit()
    _set_session_cookie(response, settings, sessions.create(user.id))


@router.get("/me")
def me(principal: CurrentPrincipal, db: Db) -> MeOut:
    access = principal.access
    return MeOut(
        user=UserOut.model_validate(principal.user),
        sites=[SiteOut.model_validate(s) for s in identity.accessible_sites(db, principal.user, access)],
        organization_permissions=sorted(access.organization_wide),
        site_permissions=[
            SitePermissions(site_id=site, permissions=sorted(codes)) for site, codes in access.by_site.items()
        ],
        csrf_token=principal.csrf_token,
    )


@router.post("/logout")
def logout(
    principal: CurrentPrincipal, response: Response, db: Db, settings: Config, sessions: Sessions
) -> LogoutOut:
    sessions.delete(principal.session_token)
    audit.record(
        db,
        organization_id=principal.user.organization_id,
        actor_id=principal.user.id,
        action="auth.logout",
        resource_type="user",
        resource_id=principal.user.id,
    )
    db.commit()
    response.delete_cookie(
        session_cookie(settings), path="/", secure=settings.secure_cookies, httponly=True, samesite="lax"
    )
    entra = settings.auth_mode == "entra"
    return LogoutOut(redirect_url=get_entra_client().logout_url() if entra else "/login")
