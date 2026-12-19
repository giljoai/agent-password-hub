"""FastAPI application factory for the GiljoAI Agent Password Hub HTTP API.

The app exposes the owner API under ``/api/v1``. Other routers (the Streamable
HTTP MCP endpoint and the one-time fetch endpoint) can be added by passing them
as ``extra_routers`` or by calling ``app.include_router(...)`` on the returned
app. Shared services live on ``app.state.hub`` (and mirrored attributes
``app.state.vault``, ``app.state.settings``, ``app.state.sessions``,
``app.state.fetch_links``, ``app.state.fetch_limiter``) so those routers use the
same vault instance and rate limiters.
"""

from __future__ import annotations

import logging
import os
from collections.abc import AsyncIterator, Sequence
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import APIRouter, FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from . import owner_api, website
from .api_deps import get_state
from .errors import HubError
from .hub_state import AppConfig, HubState
from .vault import Vault

logger = logging.getLogger(__name__)

ERROR_STATUS: dict[str, int] = {
    "HUB_ERROR": 500,
    "HUB_LOCKED": 423,
    "VALIDATION_ERROR": 400,
    "UNKNOWN_TYPE": 400,
    "CONFIRM_REQUIRED": 400,
    "NOT_FOUND": 404,
    "CONFLICT": 409,
    "DUPLICATE_NAME": 409,
    "ALREADY_CONFIGURED": 409,
    "AUTH_FAILED": 401,
    "RECOVERY_FAILED": 400,
    "TOKEN_INVALID": 401,
    "BACKUP_FAILED": 400,
    "BACKUP_WRONG_KEY": 400,
    "BACKUP_CORRUPT": 400,
    "IMPORT_ERROR": 400,
    "INSECURE_KEY_FILE": 400,
    "LINK_GONE": 410,
    "CSRF_FAILED": 403,
    "REAUTH_REQUIRED": 401,
    "RATE_LIMITED": 429,
    "FORBIDDEN": 403,
    "PAYLOAD_TOO_LARGE": 413,
    "KEYRING_CORRUPT": 400,
    "HOST_MISMATCH": 400,
    "REDIRECT_REFUSED": 400,
    "WRITES_NOT_ALLOWED": 403,
    "HEADER_OVERRIDE_REFUSED": 400,
    "SUDO_NOT_ALLOWED": 403,
    "HOST_KEY_CHANGED": 409,
    "HOST_KEY_UNVERIFIED": 409,
    "BAD_KEY_FORMAT": 400,
    "PASSPHRASE_PROTECTED_KEY": 400,
    "OPERATION_FAILED": 502,
    "OPERATION_TIMEOUT": 504,
    "HUB_MODE_NOT_ALLOWED": 403,
    "GRANT_DENIED": 403,
    "TOKEN_REVOKED": 403,
    "PROTECTED_ENTRY": 403,
    "DEPOSIT_GONE": 410,
    "DEPOSIT_ACTIVE": 409,
    "REQUEST_EXISTS": 409,
}

_SECURITY_HEADERS = {
    "Cache-Control": "no-store",
    "Pragma": "no-cache",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
}

# Token grants, the retirement decision queue, scoped maintenance and explicit
# token entry_scope are additive owner API changes; v1 stays valid.
OWNER_API_VERSION = "1.2.0"
MCP_CONTRACT_VERSION = "2026-12-scoped-maintenance-1"


def _error_body(code: str, message: str, details: dict[str, Any] | None = None) -> dict[str, Any]:
    return {"error": {"code": code, "message": message, "details": details or {}}}


def _error_response(
    status_code: int,
    code: str,
    message: str,
    details: dict[str, Any] | None = None,
) -> JSONResponse:
    return JSONResponse(
        status_code=status_code,
        content=_error_body(code, message, details),
        headers=dict(_SECURITY_HEADERS),
    )


def _hub_error_response(exc: HubError) -> JSONResponse:
    status_code = ERROR_STATUS.get(exc.code, 400)
    return _error_response(status_code, exc.code, exc.message, exc.details)


def create_app(
    *,
    vault: Vault | None = None,
    config: AppConfig | None = None,
    db_path: Path | str | None = None,
    extra_routers: Sequence[APIRouter] | None = None,
) -> FastAPI:
    if config is None:
        if db_path is not None:
            resolved = db_path
        elif vault is not None:
            resolved = vault.db_path
        else:
            resolved = None
        if resolved is None:
            raise ValueError("create_app requires a config, db_path or vault")
        config = AppConfig(db_path=Path(resolved))
    elif db_path is not None:
        config.db_path = Path(db_path)
    if vault is None:
        vault = Vault(config.db_path)
    state = HubState(vault, config)

    app = FastAPI(
        title="GiljoAI Agent Password Hub API",
        version=OWNER_API_VERSION,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    state.bind_app_state(app.state)

    app.include_router(owner_api.router, prefix="/api/v1")
    app.include_router(website.router)
    if extra_routers:
        for extra in extra_routers:
            app.include_router(extra)

    @app.middleware("http")
    async def security_middleware(request: Request, call_next: Any) -> Any:
        content_length = request.headers.get("content-length")
        if content_length:
            try:
                size = int(content_length)
            except ValueError:
                size = 0
            if size > state.config.max_body_bytes:
                return _error_response(
                    413, "PAYLOAD_TOO_LARGE", "Request body is too large"
                )
        try:
            response = await call_next(request)
        except HubError as exc:
            return _hub_error_response(exc)
        for key, value in _SECURITY_HEADERS.items():
            response.headers.setdefault(key, value)
        return response

    @app.exception_handler(HubError)
    async def hub_error_handler(request: Request, exc: HubError) -> JSONResponse:
        del request
        return _hub_error_response(exc)

    @app.exception_handler(RequestValidationError)
    async def request_validation_handler(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        del request
        fields = [
            {
                "loc": [str(part) for part in error.get("loc", ())],
                "msg": str(error.get("msg", "Invalid value")),
                "type": str(error.get("type", "value_error")),
            }
            for error in exc.errors()
        ]
        return _error_response(
            400,
            "VALIDATION_ERROR",
            "Request validation failed",
            {"fields": fields},
        )

    @app.exception_handler(StarletteHTTPException)
    async def http_error_handler(
        request: Request, exc: StarletteHTTPException
    ) -> JSONResponse:
        del request
        code = {
            404: "NOT_FOUND",
            405: "METHOD_NOT_ALLOWED",
            401: "AUTH_FAILED",
            403: "FORBIDDEN",
            409: "CONFLICT",
        }.get(exc.status_code, "HTTP_ERROR")
        message = exc.detail if isinstance(exc.detail, str) else "HTTP error"
        return _error_response(exc.status_code, code, message)

    @app.exception_handler(Exception)
    async def unhandled_error_handler(request: Request, exc: Exception) -> JSONResponse:
        del request
        logger.error("Unhandled API error: %s", type(exc).__name__)
        return _error_response(500, "HUB_ERROR", "Internal server error")

    @app.get("/healthz", include_in_schema=False)
    def healthz(request: Request) -> dict[str, Any]:
        hub: HubState = get_state(request)
        return {"status": "ok", "locked": hub.vault.locked}

    return app


def create_full_app(
    *,
    vault: Vault | None = None,
    config: AppConfig | None = None,
    db_path: Path | str | None = None,
) -> FastAPI:
    """Build the full hub app: owner API, fetch/deposit endpoints and MCP endpoint."""
    from .deposit_routes import router as deposit_router
    from .fetch_routes import router as fetch_router
    from .mcp_server import build_mcp_mount

    app = create_app(
        vault=vault,
        config=config,
        db_path=db_path,
        extra_routers=[fetch_router, deposit_router],
    )
    from starlette.routing import Route

    mcp_app, _server, session_manager = build_mcp_mount(lambda: app.state.hub)
    app.state.mcp_session_manager = session_manager
    app.router.routes.append(
        Route("/mcp", endpoint=mcp_app, include_in_schema=False)
    )
    original_lifespan = app.router.lifespan_context

    @asynccontextmanager
    async def lifespan(app_instance: FastAPI) -> AsyncIterator[Any]:
        async with session_manager.run(), original_lifespan(app_instance) as state:
            yield state

    app.router.lifespan_context = lifespan
    return app


def create_app_from_env() -> FastAPI:
    """Factory for ``uvicorn --factory password_hub.app:create_app_from_env``."""
    db_path = os.environ.get("GPH_DB_PATH")
    if not db_path:
        raise RuntimeError("GPH_DB_PATH is required")
    key_file = os.environ.get("GPH_KEY_FILE_PATH")
    secure_env = os.environ.get("GPH_SECURE_COOKIES", "1").strip().lower()
    secure_cookies = secure_env not in {"0", "false", "no", "off"}
    config = AppConfig(
        db_path=Path(db_path),
        key_file_path=Path(key_file) if key_file else None,
        secure_cookies=secure_cookies,
    )
    return create_app(config=config)


def create_full_app_from_env() -> FastAPI:
    """Factory for the full hub app (owner API + fetch endpoint + MCP endpoint)."""
    db_path = os.environ.get("GPH_DB_PATH")
    if not db_path:
        raise RuntimeError("GPH_DB_PATH is required")
    key_file = os.environ.get("GPH_KEY_FILE_PATH")
    secure_env = os.environ.get("GPH_SECURE_COOKIES", "1").strip().lower()
    secure_cookies = secure_env not in {"0", "false", "no", "off"}
    config = AppConfig(
        db_path=Path(db_path),
        key_file_path=Path(key_file) if key_file else None,
        secure_cookies=secure_cookies,
    )
    return create_full_app(config=config)
