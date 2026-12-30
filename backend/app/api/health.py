import logging

import redis
from fastapi import APIRouter
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from app.api.deps import Db, Sessions
from app.core.errors import AppError

router = APIRouter(prefix="/health", tags=["health"])
logger = logging.getLogger("taw.health")


@router.get("/live")
def live() -> dict[str, str]:
    return {"status": "ok"}


@router.get("/ready")
def ready(db: Db, sessions: Sessions) -> dict[str, str]:
    try:
        db.execute(text("SELECT 1 FROM alembic_version"))
        sessions.ping()
    except (SQLAlchemyError, redis.RedisError) as exc:
        logger.warning("Not ready: %s", type(exc).__name__)
        raise AppError(503, "not_ready", "A required service is unavailable.") from exc
    return {"status": "ok"}
