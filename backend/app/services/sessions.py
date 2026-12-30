"""Server-side sessions in Redis. The browser only holds a random identifier."""

import hashlib
import json
import secrets
import time
from dataclasses import asdict, dataclass
from functools import lru_cache
from uuid import UUID

import redis

from app.core.config import get_settings

LOGIN_FLOW_SECONDS = 600


@dataclass(frozen=True)
class SessionData:
    user_id: str
    csrf_token: str
    created_at: float

    @property
    def user_uuid(self) -> UUID:
        return UUID(self.user_id)


@dataclass(frozen=True)
class LoginFlow:
    """Everything needed to verify the callback of one sign-in attempt."""

    nonce: str
    code_verifier: str
    browser_binding: str
    next_path: str


def _key(kind: str, token: str) -> str:
    # Hashed, so that read access to Redis does not reveal usable session cookies.
    return f"{kind}:{hashlib.sha256(token.encode()).hexdigest()}"


class SessionStore:
    def __init__(self, client: redis.Redis, idle_seconds: int, absolute_seconds: int) -> None:
        self._redis = client
        self._idle = idle_seconds
        self._absolute = absolute_seconds

    def ping(self) -> None:
        self._redis.ping()

    def create(self, user_id: UUID) -> str:
        token = secrets.token_urlsafe(32)
        data = SessionData(str(user_id), secrets.token_urlsafe(32), time.time())
        self._redis.set(_key("session", token), json.dumps(asdict(data)), ex=self._idle)
        return token

    def get(self, token: str) -> SessionData | None:
        key = _key("session", token)
        raw = self._redis.get(key)
        if raw is None:
            return None
        data = SessionData(**json.loads(raw))
        remaining = int(data.created_at + self._absolute - time.time())
        if remaining <= 0:
            self._redis.delete(key)
            return None
        self._redis.expire(key, min(self._idle, remaining))
        return data

    def delete(self, token: str) -> None:
        self._redis.delete(_key("session", token))

    def save_flow(self, state: str, flow: LoginFlow) -> None:
        self._redis.set(_key("login", state), json.dumps(asdict(flow)), ex=LOGIN_FLOW_SECONDS)

    def take_flow(self, state: str) -> LoginFlow | None:
        """Single use: a replayed callback finds nothing."""
        raw = self._redis.getdel(_key("login", state))
        return LoginFlow(**json.loads(raw)) if raw else None


@lru_cache
def get_session_store() -> SessionStore:
    settings = get_settings()
    client = redis.Redis.from_url(settings.redis_url(1), socket_timeout=5, socket_connect_timeout=5)
    return SessionStore(client, settings.session_idle_minutes * 60, settings.session_absolute_hours * 3600)
