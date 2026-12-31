from fastapi import FastAPI

from app.api import ai, auth, dashboard, findings, health, identity, integrations, inventory, operations, policies
from app.core.config import get_settings
from app.core.correlation import CorrelationMiddleware, configure_logging
from app.core.errors import install_error_handlers

API_PREFIX = "/api/v1"


def create_app() -> FastAPI:
    settings = get_settings()
    settings.require_web_ready()
    configure_logging()

    # Interactive documentation is for development. Production uses the exported schema.
    docs = settings.app_env != "production"
    app = FastAPI(
        title="TAW Guardian AI",
        version="0.1.0",
        openapi_url=f"{API_PREFIX}/openapi.json" if docs else None,
        docs_url=f"{API_PREFIX}/docs" if docs else None,
        redoc_url=None,
    )
    app.add_middleware(CorrelationMiddleware)
    install_error_handlers(app)

    app.include_router(health.router, prefix=API_PREFIX)
    app.include_router(auth.router, prefix=API_PREFIX)
    app.include_router(identity.router, prefix=API_PREFIX)
    app.include_router(inventory.router, prefix=API_PREFIX)
    app.include_router(integrations.router, prefix=API_PREFIX)
    app.include_router(policies.router, prefix=API_PREFIX)
    app.include_router(findings.router, prefix=API_PREFIX)
    app.include_router(ai.router, prefix=API_PREFIX)
    app.include_router(dashboard.router, prefix=API_PREFIX)
    app.include_router(operations.router, prefix=API_PREFIX)
    if settings.auth_mode == "dev":
        app.include_router(auth.dev_router, prefix=API_PREFIX)
    return app
