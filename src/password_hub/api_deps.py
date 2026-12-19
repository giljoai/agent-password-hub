"""Authentication, CSRF and fresh-reauthentication dependencies for API v1."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Annotated, cast

from fastapi import Depends, Request

from .errors import AuthError, HubError
from .hub_state import HubState
from .sessions import SessionRecord


@dataclass(frozen=True)
class AuthContext:
    session_token: str
    csrf_token: str | None
    record: SessionRecord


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
    token = request.cookies.get(state.config.cookie_name)
    if not token:
        raise AuthError("Authentication required")
    record = state.sessions.verify(token)
    csrf = request.headers.get("X-CSRF-Token")
    if require_csrf and not state.sessions.verify_csrf(token, csrf or ""):
        raise HubError("CSRF check failed", code="CSRF_FAILED")
    if require_fresh and state.sessions.requires_reauth(token):
        raise HubError("Fresh authentication required", code="REAUTH_REQUIRED")
    return AuthContext(session_token=token, csrf_token=csrf, record=record)


def require_owner(request: Request) -> AuthContext:
    return authenticate(request)


def require_csrf(request: Request) -> AuthContext:
    return authenticate(request, require_csrf=True)


def require_fresh_auth(request: Request) -> AuthContext:
    return authenticate(request, require_fresh=True)


def require_fresh_csrf(request: Request) -> AuthContext:
    return authenticate(request, require_csrf=True, require_fresh=True)


OwnerDep = Annotated[AuthContext, Depends(require_owner)]
CsrfDep = Annotated[AuthContext, Depends(require_csrf)]
FreshDep = Annotated[AuthContext, Depends(require_fresh_auth)]
FreshCsrfDep = Annotated[AuthContext, Depends(require_fresh_csrf)]
