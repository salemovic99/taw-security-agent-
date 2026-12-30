"""Microsoft Entra ID sign-in: authorization code flow with PKCE, single tenant."""

import base64
import hashlib
import hmac
import logging
from functools import lru_cache
from typing import Any
from urllib.parse import urlencode

import httpx
import jwt

from app.core.config import Settings, get_settings

logger = logging.getLogger("taw.oidc")


class OidcError(Exception):
    """Sign-in failed. The message is for logs and is never shown to the browser."""


class EntraClient:
    def __init__(self, settings: Settings) -> None:
        settings.require_web_ready()
        if settings.entra_client_secret is None:
            raise RuntimeError("Entra sign-in is not configured")
        self._tenant = str(settings.entra_tenant_id)
        self._client_id = str(settings.entra_client_id)
        self._secret = settings.entra_client_secret
        self._redirect_uri = f"{settings.public_url}/api/v1/auth/callback"
        self._authority = f"https://login.microsoftonline.com/{self._tenant}"
        self.issuer = f"{self._authority}/v2.0"
        self._post_logout = f"{settings.public_url}/login"
        self._jwks = jwt.PyJWKClient(f"{self._authority}/discovery/v2.0/keys", timeout=10)

    def authorization_url(self, state: str, nonce: str, code_verifier: str) -> str:
        digest = hashlib.sha256(code_verifier.encode()).digest()
        query = {
            "client_id": self._client_id,
            "response_type": "code",
            "response_mode": "query",
            "redirect_uri": self._redirect_uri,
            "scope": "openid profile email",
            "state": state,
            "nonce": nonce,
            "code_challenge": base64.urlsafe_b64encode(digest).rstrip(b"=").decode(),
            "code_challenge_method": "S256",
        }
        return f"{self._authority}/oauth2/v2.0/authorize?{urlencode(query)}"

    def logout_url(self) -> str:
        return f"{self._authority}/oauth2/v2.0/logout?" + urlencode(
            {"post_logout_redirect_uri": self._post_logout}
        )

    def exchange_code(self, code: str, code_verifier: str, nonce: str) -> dict[str, Any]:
        try:
            response = httpx.post(
                f"{self._authority}/oauth2/v2.0/token",
                data={
                    "grant_type": "authorization_code",
                    "client_id": self._client_id,
                    "client_secret": self._secret.get_secret_value(),
                    "code": code,
                    "code_verifier": code_verifier,
                    "redirect_uri": self._redirect_uri,
                },
                timeout=15,
            )
            body = response.json()
        except (httpx.HTTPError, ValueError) as exc:
            raise OidcError("token endpoint is unavailable") from exc
        if response.status_code != 200 or not isinstance(body, dict) or "id_token" not in body:
            codes = body.get("error_codes") if isinstance(body, dict) else None
            raise OidcError(f"token exchange rejected (status {response.status_code}, codes {codes})")

        token = body["id_token"]
        try:
            key = self._jwks.get_signing_key_from_jwt(token).key
        except jwt.PyJWTError as exc:
            raise OidcError("signing key could not be resolved") from exc
        return self.verify_id_token(token, key, nonce)

    def verify_id_token(self, token: str, key: Any, nonce: str) -> dict[str, Any]:
        try:
            claims = jwt.decode(
                token,
                key,
                algorithms=["RS256"],
                audience=self._client_id,
                issuer=self.issuer,
                leeway=60,
                options={"require": ["exp", "iat", "iss", "aud", "sub", "nonce", "tid"]},
            )
        except jwt.PyJWTError as exc:
            raise OidcError(f"ID token rejected: {type(exc).__name__}") from exc
        if not hmac.compare_digest(str(claims["nonce"]).encode(), nonce.encode()):
            raise OidcError("nonce mismatch")
        if claims["tid"] != self._tenant:
            raise OidcError("tenant mismatch")
        return claims


@lru_cache
def get_entra_client() -> EntraClient:
    return EntraClient(get_settings())
