"""Authentication, CSRF and fresh-reauthentication dependencies for API v1."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Annotated, Any, cast

from fastapi import Depends, Request
from starlette.datastructures import FormData
from starlette.requests import ClientDisconnect

from .errors import AuthError, HubError, HubLockedError
from .hub_state import HubState
from .sessions import SessionRecord, SessionService
from .workers import OWNER


@dataclass(frozen=True)
class AuthContext:
    session_token: str
    csrf_token: str | None
    record: SessionRecord
    sessions: SessionService


def get_state(request: Request) -> HubState:
    return cast(HubState, request.app.state.hub)


def client_ip(request: Request) -> str:
    if request.client is None or not request.client.host:
        return "unknown"
    return request.client.host


def is_loopback(request: Request) -> bool:
    if request.client is None:
        return False
    host = request.client.host
    return host in {"127.0.0.1", "::1", "localhost"} or host.startswith("127.")


def authenticate(
    request: Request,
    *,
    require_csrf: bool = False,
    require_fresh: bool = False,
) -> AuthContext:
    state = get_state(request)
    sessions = state.sessions
    token = request.cookies.get(state.config.cookie_name)
    if not token:
        raise AuthError("Authentication required")
    record = sessions.verify(token)
    csrf = request.headers.get("X-CSRF-Token")
    if require_csrf and not sessions.verify_csrf(token, csrf or ""):
        raise HubError("CSRF check failed", code="CSRF_FAILED")
    if require_fresh and sessions.requires_reauth(token):
        raise HubError("Fresh authentication required", code="REAUTH_REQUIRED")
    return AuthContext(session_token=token, csrf_token=csrf, record=record, sessions=sessions)


async def _owner(request: Request, **needs: bool) -> AuthContext:
    ctx = await OWNER.run(authenticate, request, **needs)
    ctx.sessions.bind(ctx.record)  # here, so that the route and all its threads see it
    return ctx


async def require_owner(request: Request) -> AuthContext:
    return await _owner(request)


async def require_csrf(request: Request) -> AuthContext:
    return await _owner(request, require_csrf=True)


async def require_fresh_auth(request: Request) -> AuthContext:
    return await _owner(request, require_fresh=True)


async def require_fresh_csrf(request: Request) -> AuthContext:
    return await _owner(request, require_csrf=True, require_fresh=True)


def signed_in(request: Request) -> bool:
    """From memory. For Lock and whatever comes before sign-in, so that no stranger makes
    the hub wait for the database or take an upload."""
    state = get_state(request)
    try:
        state.sessions.recall(request.cookies.get(state.config.cookie_name))
    except (AuthError, HubLockedError):
        return False
    return True


OwnerDep = Annotated[AuthContext, Depends(require_owner)]
CsrfDep = Annotated[AuthContext, Depends(require_csrf)]
FreshDep = Annotated[AuthContext, Depends(require_fresh_auth)]
FreshCsrfDep = Annotated[AuthContext, Depends(require_fresh_csrf)]


async def _json_or_none(request: Request) -> Any:
    try:
        return await request.json()
    except ClientDisconnect:
        raise
    except Exception:
        return None


async def _owner_json(request: Request) -> Any:
    return await _json_or_none(request) if signed_in(request) else None


async def _form(request: Request) -> Any:
    return await request.form() if signed_in(request) else FormData()


async def _small_form(request: Request) -> Any:
    return await request.form(max_files=0)


# Read on the event loop, so that the route itself can be a normal function. That runs in
# a worker thread, where it may wait for the database and for files.
JsonDep = Annotated[Any, Depends(_json_or_none)]
OwnerJsonDep = Annotated[Any, Depends(_owner_json)]
FormDep = Annotated[Any, Depends(_form)]
SmallFormDep = Annotated[Any, Depends(_small_form)]  # for everybody, so without uploads
