"""One error shape for the whole API."""

import logging
from typing import Any

from fastapi import FastAPI, Request
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from sqlalchemy.exc import DataError
from starlette.exceptions import HTTPException

from app.core.correlation import correlation_id

logger = logging.getLogger("taw.api")


class AppError(Exception):
    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message


def not_found(what: str) -> AppError:
    return AppError(404, "not_found", f"{what} was not found.")


def _response(status: int, code: str, message: str, details: Any = None) -> JSONResponse:
    error = {"code": code, "message": message, "details": details, "correlation_id": correlation_id.get()}
    return JSONResponse({"error": error}, status_code=status)


def install_error_handlers(app: FastAPI) -> None:
    @app.exception_handler(AppError)
    def handle_app_error(_: Request, exc: AppError) -> JSONResponse:
        return _response(exc.status, exc.code, exc.message)

    @app.exception_handler(HTTPException)
    def handle_http_error(_: Request, exc: HTTPException) -> JSONResponse:
        return _response(exc.status_code, "http_error", str(exc.detail))

    @app.exception_handler(RequestValidationError)
    def handle_validation(_: Request, exc: RequestValidationError) -> JSONResponse:
        # The rejected input is left out: it may contain sensitive values.
        details = [{"loc": e["loc"], "msg": e["msg"], "type": e["type"]} for e in exc.errors()]
        return _response(422, "validation_error", "The request is not valid.", jsonable_encoder(details))

    @app.exception_handler(DataError)
    def handle_data_error(_: Request, exc: DataError) -> JSONResponse:
        # For example a NUL character, which PostgreSQL cannot store. The values are not in the log (see db/session.py).
        logger.warning("The database refused a value", exc_info=exc)
        return _response(422, "invalid_value", "The request contains a value that cannot be stored.")

    @app.exception_handler(Exception)
    def handle_unexpected(_: Request, exc: Exception) -> JSONResponse:
        logger.error("Unhandled error", exc_info=exc)
        return _response(500, "internal_error", "An unexpected error occurred.")
