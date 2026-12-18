"""FastAPI application factory."""

from __future__ import annotations

import logging
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.api.routers import admin, assessments, auth, dashboard, directory, findings, health, reports
from app.config import get_settings
from app.db import get_sessionmaker
from app.schemas.api import ErrorResponse
from app.services import jobs, maintenance
from app.services.rules_sync import sync_rules

log = logging.getLogger("identityops")
API_PREFIX = "/api/v1"

_STATUS_CODES = {
    400: "bad_request",
    401: "unauthenticated",
    403: "forbidden",
    404: "not_found",
    405: "method_not_allowed",
    409: "conflict",
    413: "payload_too_large",
    422: "validation_error",
    429: "rate_limited",
    503: "unavailable",
}


def _err(description: str) -> dict[str, Any]:
    return {"model": ErrorResponse, "description": description}


# Declared on every API route so generated clients know the error envelope (overrides FastAPI's 422 schema).
ERROR_RESPONSES: dict[int | str, dict[str, Any]] = {
    401: _err("Not authenticated, or the session expired"),
    403: _err("Insufficient role, missing/invalid CSRF token, or feature disabled"),
    404: _err("Not found (also returned for objects of other tenants)"),
    409: _err("Conflict with the current state"),
    413: _err("Request body too large"),
    422: _err("Validation failed (details never echo submitted values)"),
    429: _err("Rate limited; see Retry-After"),
}


def _error(
    status_code: int, message: str, request: Request, extra: dict[str, Any] | None = None
) -> JSONResponse:
    body: dict[str, Any] = {
        "error": {
            "code": _STATUS_CODES.get(status_code, "error"),
            "message": message,
            "request_id": getattr(request.state, "request_id", None),
        }
    }
    if extra:
        body["error"].update(extra)
    return JSONResponse(status_code=status_code, content=body)


class BodySizeLimitMiddleware:
    """Reject request bodies above MAX_IMPORT_BYTES, including chunked bodies without Content-Length."""

    def __init__(self, app: ASGIApp, max_bytes: int, default_max_bytes: int = 64_000) -> None:
        self.app, self.max_bytes, self.default_max_bytes = app, max_bytes, default_max_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        # Only the import endpoint may receive large bodies; everything else (incl. pre-auth login) is small.
        is_import = scope["path"].endswith("/assessments/import")
        limit = self.max_bytes if is_import else self.default_max_bytes
        if is_import and not any(
            name == b"cookie" and b"io_session=" in value for name, value in scope.get("headers", [])
        ):
            # Cheap pre-check: never buffer a large body for a request that cannot be authenticated.
            await send(
                {
                    "type": "http.response.start",
                    "status": 401,
                    "headers": [(b"content-type", b"application/json")],
                }
            )
            await send(
                {
                    "type": "http.response.body",
                    "body": b'{"error":{"code":"unauthenticated","message":"Authentication required"}}',
                }
            )
            return
        for name, value in scope.get("headers", []):
            if name == b"content-length" and value.isdigit() and int(value) > limit:
                await self._reject(send)
                return
        # Bodies without (or with a lying) Content-Length: buffer up to the limit, then replay to the app.
        # Raising from receive() is not enough, because FastAPI converts it into a 400 during body parsing.
        if scope.get("method") in ("POST", "PUT", "PATCH"):
            chunks: list[bytes] = []
            received = 0
            while True:
                message = await receive()
                if message["type"] != "http.request":
                    break
                body = message.get("body", b"")
                received += len(body)
                if received > limit:
                    await self._reject(send)
                    return
                chunks.append(body)
                if not message.get("more_body", False):
                    break
            buffered: Message = {"type": "http.request", "body": b"".join(chunks), "more_body": False}
            sent = False

            async def replay() -> Message:
                nonlocal sent
                if not sent:
                    sent = True
                    return buffered
                return await receive()

            await self.app(scope, replay, send)
            return
        await self.app(scope, receive, send)

    @staticmethod
    async def _reject(send: Send) -> None:
        await send(
            {
                "type": "http.response.start",
                "status": 413,
                "headers": [(b"content-type", b"application/json")],
            }
        )
        await send(
            {
                "type": "http.response.body",
                "body": b'{"error":{"code":"payload_too_large","message":"Request body too large"}}',
            }
        )


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    try:
        with get_sessionmaker()() as db:
            sync_rules(db)
            db.commit()
    except Exception:  # database not migrated yet; rules are also synced lazily on ingestion
        log.warning("Rule catalogue sync skipped at startup (database not ready?)")
    try:
        maintenance.run_once()  # fail jobs orphaned by a previous process, reopen lapsed acceptances
    except Exception:
        log.warning("Startup maintenance skipped (database not ready?)")
    background = maintenance.start_background()
    yield
    background.stop()
    jobs.runner().wait_idle(timeout=10)
    jobs.runner().shutdown()


def create_app() -> FastAPI:
    settings = get_settings()
    docs = not settings.is_production
    app = FastAPI(
        title="IdentityOps API",
        version="0.1.0",
        description="Active Directory identity risk assessment. Read-only analysis: IdentityOps never writes "
        "to the directory.",
        openapi_url=f"{API_PREFIX}/openapi.json" if docs else None,
        docs_url=f"{API_PREFIX}/docs" if docs else None,
        redoc_url=None,
        lifespan=lifespan,
    )

    @app.middleware("http")
    async def request_context(request: Request, call_next: Callable[[Request], Awaitable[Any]]) -> Any:
        request.state.request_id = uuid.uuid4().hex
        response = await call_next(request)
        response.headers["X-Request-ID"] = request.state.request_id
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("Cache-Control", "no-store")
        if not request.url.path.endswith("/docs"):
            response.headers.setdefault(
                "Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'"
            )
        return response

    app.add_middleware(BodySizeLimitMiddleware, max_bytes=settings.max_import_bytes)
    if settings.cors_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=settings.cors_origins,
            allow_credentials=True,
            allow_methods=["GET", "POST", "PATCH"],
            allow_headers=["Content-Type", "X-CSRF-Token"],
        )

    @app.exception_handler(StarletteHTTPException)
    async def http_exc(request: Request, exc: StarletteHTTPException) -> JSONResponse:
        resp = _error(exc.status_code, str(exc.detail), request)
        for k, v in (exc.headers or {}).items():
            resp.headers[k] = v
        return resp

    @app.exception_handler(RequestValidationError)
    async def validation_exc(request: Request, exc: RequestValidationError) -> JSONResponse:
        # Never echo submitted input back (it may contain directory data); cap the number of errors.
        errs = [
            {"loc": [str(x) for x in e.get("loc", ())][:8], "msg": str(e.get("msg", ""))[:300]}
            for e in exc.errors()[:20]
        ]
        return _error(
            422, "Request validation failed", request, {"details": errs, "error_count": len(exc.errors())}
        )

    @app.exception_handler(Exception)
    async def unhandled(request: Request, exc: Exception) -> JSONResponse:
        log.exception("Unhandled error request_id=%s", getattr(request.state, "request_id", None))
        return _error(500, "Internal server error", request)

    app.include_router(health.router, prefix=API_PREFIX)
    for r in (
        auth.router,
        dashboard.router,
        assessments.router,
        directory.router,
        findings.router,
        reports.router,
        admin.router,
    ):
        app.include_router(r, prefix=API_PREFIX, responses=ERROR_RESPONSES)
    return app


app = create_app()
