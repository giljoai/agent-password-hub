"""One-time fetch endpoint: ``GET /t/<token>`` returns a bare value once."""

from __future__ import annotations

from fastapi import APIRouter, Request, Response

from .api_deps import client_ip, get_state
from .errors import LinkGoneError
from .hub_state import HubState
from .workers import LINKS

router = APIRouter(tags=["fetch"])


@router.get("/t/{token}", include_in_schema=False)
@LINKS
def fetch_link(request: Request, token: str) -> Response:
    hub: HubState = get_state(request)
    try:
        redemption = hub.fetch_links.redeem(token, source_ip=client_ip(request))
    except LinkGoneError:
        return Response(
            status_code=410,
            headers={"Cache-Control": "no-store"},
        )
    value = redemption.value
    content = value if isinstance(value, bytes) else value.encode("utf-8")
    response = Response(content=content, media_type="text/plain")
    response.headers["Cache-Control"] = "no-store"
    return response
