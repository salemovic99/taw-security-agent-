"""Request context: a correlation id and the client address, for logs and audit records.

Set in middleware, not in a dependency: synchronous dependencies run in a worker
thread with a copy of the context, so a value set there would be lost.
"""

import logging
import re
from contextvars import ContextVar
from ipaddress import ip_address
from uuid import uuid4

from starlette.datastructures import Headers, MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

correlation_id: ContextVar[str | None] = ContextVar("correlation_id", default=None)
source_ip: ContextVar[str | None] = ContextVar("source_ip", default=None)
_VALID = re.compile(r"[A-Za-z0-9-]{8,100}")
HEADER = "X-Correlation-ID"


def _client_ip(scope: Scope) -> str | None:
    client = scope.get("client")
    try:
        return str(ip_address(client[0])) if client else None
    except ValueError:
        return None


class CorrelationMiddleware:
    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        supplied = Headers(scope=scope).get(HEADER, "")
        value = supplied if _VALID.fullmatch(supplied) else str(uuid4())
        correlation_id.set(value)
        source_ip.set(_client_ip(scope))

        async def send_with_header(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                headers[HEADER] = value
                headers["Cache-Control"] = "no-store"  # responses are personal and must not be cached
            await send(message)

        await self.app(scope, receive, send_with_header)


class _CorrelationFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        record.correlation_id = correlation_id.get() or "-"
        return True


def configure_logging() -> None:
    handler = logging.StreamHandler()
    handler.addFilter(_CorrelationFilter())
    handler.setFormatter(
        logging.Formatter("%(asctime)s %(levelname)s %(name)s [%(correlation_id)s] %(message)s")
    )
    root = logging.getLogger("taw")
    root.handlers = [handler]
    root.setLevel(logging.INFO)
    root.propagate = False
