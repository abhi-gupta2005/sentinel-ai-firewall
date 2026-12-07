"""One error envelope for every failure:

    {"error": {"code": "...", "message": "...", "request_id": "...", "details": [...]}}

Validation errors never echo the submitted values (they may hold secrets),
and unexpected errors never return stack traces.
"""

from __future__ import annotations

import logging
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.core.policy import PolicyError
from app.providers.base import ProviderError
from app.tools.approvals import ApprovalError

log = logging.getLogger("sentinel.api")

_HTTP_CODES = {
    400: "bad_request",
    401: "unauthorized",
    403: "forbidden",
    404: "not_found",
    405: "method_not_allowed",
    409: "conflict",
    413: "payload_too_large",
    415: "unsupported_media_type",
    422: "validation_error",
    429: "rate_limited",
}


class APIError(Exception):
    def __init__(
        self,
        status: int,
        code: str,
        message: str,
        *,
        details: list[Any] | None = None,
        headers: dict[str, str] | None = None,
    ):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message
        self.details = details
        self.headers = headers


def request_id_of(request: Request) -> str | None:
    return getattr(request.state, "request_id", None)


def envelope(
    status: int,
    code: str,
    message: str,
    request_id: str | None,
    details: list[Any] | None = None,
    headers: dict[str, str] | None = None,
) -> JSONResponse:
    body: dict[str, Any] = {"code": code, "message": message, "request_id": request_id}
    if details:
        body["details"] = details
    return JSONResponse({"error": body}, status_code=status, headers=headers)


def _clean_validation(errors: list[dict[str, Any]]) -> list[dict[str, Any]]:
    cleaned = []
    for err in errors[:20]:
        msg = str(err.get("msg", "invalid value"))
        cleaned.append({"loc": [str(p) for p in err.get("loc", ())], "msg": msg[:300], "type": err.get("type")})
    return cleaned


def install_error_handlers(app: FastAPI) -> None:
    @app.exception_handler(APIError)
    async def _api_error(request: Request, exc: APIError):
        return envelope(exc.status, exc.code, exc.message, request_id_of(request), exc.details, exc.headers)

    @app.exception_handler(RequestValidationError)
    async def _validation(request: Request, exc: RequestValidationError):
        return envelope(422, "validation_error", "Request validation failed", request_id_of(request),
                        _clean_validation(exc.errors()))

    @app.exception_handler(StarletteHTTPException)
    async def _http(request: Request, exc: StarletteHTTPException):
        code = _HTTP_CODES.get(exc.status_code, "http_error")
        message = exc.detail if isinstance(exc.detail, str) else code.replace("_", " ")
        return envelope(exc.status_code, code, message, request_id_of(request), headers=getattr(exc, "headers", None))

    @app.exception_handler(PolicyError)
    async def _policy(request: Request, exc: PolicyError):
        return envelope(400, "invalid_policy", str(exc)[:2000], request_id_of(request))

    @app.exception_handler(ApprovalError)
    async def _approval(request: Request, exc: ApprovalError):
        status = 404 if "not found" in str(exc) else 409
        return envelope(status, "approval_error", str(exc), request_id_of(request))

    @app.exception_handler(ProviderError)
    async def _provider(request: Request, exc: ProviderError):
        log.warning("provider error", extra={"request_id": request_id_of(request), "code": exc.code})
        headers = {"Retry-After": str(int(exc.retry_after))} if exc.retry_after else None
        return envelope(exc.status, exc.code, str(exc), request_id_of(request), headers=headers)

    @app.exception_handler(Exception)
    async def _unexpected(request: Request, exc: Exception):
        log.exception("unhandled error", extra={"request_id": request_id_of(request), "path": request.url.path})
        return envelope(500, "internal_error", "An internal error occurred", request_id_of(request))
