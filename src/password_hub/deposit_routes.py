"""Write-only deposit endpoint: ``POST /deposit/<ticket>``.

Secret values for ``create_entry`` and ``rotate_secret`` never travel through the
MCP channel (tool arguments are recorded in harness transcripts). Instead an MCP
tool returns a short-lived single-use write-only URL bound to the requesting token,
source IP, action, target entry/revision and field layout. The caller posts the
values here and the hub applies them atomically, answering with identifiers and
outcome only. No deposit response ever contains a secret value.

The endpoint is authenticated by the unguessable ticket itself (256 bits, stored
only as a hash) and bound to the token and source IP recorded when it was issued.
Every authentication/state refusal has the same 410 ``DEPOSIT_GONE`` body so an
attacker cannot tell unknown, expired, used, wrong-address or revoked apart.
"""

from __future__ import annotations

import base64
import json
from typing import Any

from fastapi import APIRouter, Request, Response

from .api_deps import client_ip, get_state
from .errors import DepositGoneError, HubError, HubLockedError, ValidationError
from .hub_state import HubState
from .maintenance import _hash_ticket

router = APIRouter(tags=["deposit"])

MAX_FIELD_VALUE_TEXT = 1_048_576


def _error_response(status_code: int, code: str, message: str) -> Response:
    body = json.dumps({"error": {"code": code, "message": message}}).encode("utf-8")
    return Response(
        content=body,
        status_code=status_code,
        media_type="application/json",
        headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
    )


def _decode_b64(value_base64: Any) -> bytes:
    if not isinstance(value_base64, str):
        raise ValidationError("value_base64 must be text")
    try:
        return base64.b64decode(value_base64.encode("ascii"), validate=True)
    except Exception:
        raise ValidationError("value_base64 is not valid base64") from None


def _parse_create_fields(body: dict[str, Any]) -> list[dict[str, Any]]:
    fields = body.get("fields")
    if not isinstance(fields, list):
        raise ValidationError("fields must be a list")
    cleaned: list[dict[str, Any]] = []
    for raw in fields:
        if not isinstance(raw, dict):
            raise ValidationError("Each field must be an object")
        label = raw.get("label")
        if not isinstance(label, str) or not label.strip():
            raise ValidationError("Field label is required")
        value = raw.get("value")
        value_base64 = raw.get("value_base64")
        if value is not None and value_base64 is not None:
            raise ValidationError("Provide value or value_base64, not both")
        if value_base64 is not None:
            value = _decode_b64(value_base64)
        if value is None:
            raise ValidationError(f"Field {label} has no deposited value")
        cleaned.append({"label": label, "value": value})
    return cleaned


def _parse_rotate_value(body: dict[str, Any]) -> str | bytes:
    value = body.get("value")
    value_base64 = body.get("value_base64")
    if value is not None and value_base64 is not None:
        raise ValidationError("Provide value or value_base64, not both")
    if value_base64 is not None:
        value = _decode_b64(value_base64)
    if value is None:
        raise ValidationError("A deposited value is required")
    if not isinstance(value, (str, bytes)):
        raise ValidationError("Deposited value must be text or base64 bytes")
    if isinstance(value, str) and len(value) > MAX_FIELD_VALUE_TEXT:
        raise ValidationError("Deposited value exceeds the 1 MB limit")
    return value


def _lookup_deposit(hub: HubState, ticket: str) -> tuple[str, bool] | None:
    """Return (action, already_unusable) for a ticket without consuming it.

    A ticket that is already consumed or expired is reported unusable so the
    route can go straight to the uniform 410 refusal and its audit row without
    parsing a body that will never be applied.
    """
    from datetime import UTC, datetime

    try:
        db = hub.vault._require_unlocked()
        row = db.query_one(
            "SELECT action, consumed_at, expires_at FROM mcp_deposits WHERE ticket_hash = ?",
            (_hash_ticket(ticket),),
        )
    except HubError:
        return None
    if not row:
        return None
    unusable = False
    if row["consumed_at"] is not None:
        unusable = True
    else:
        try:
            expires = datetime.fromisoformat(str(row["expires_at"]))
            if expires.tzinfo is None:
                expires = expires.replace(tzinfo=UTC)
            unusable = expires <= datetime.now(UTC)
        except ValueError:
            unusable = True
    return str(row["action"]), unusable


def _insecure_deposit_allowed() -> bool:
    import os

    value = os.environ.get("GPH_INSECURE_DEPOSIT", "").strip().lower()
    return value in {"1", "true", "yes", "on"}


@router.post("/deposit/{ticket}", include_in_schema=False)
async def redeem_deposit(request: Request, ticket: str) -> Response:
    hub: HubState = get_state(request)
    # Write-only deposits carry secret values, so the endpoint refuses plain HTTP
    # unless the operator explicitly opts in (GPH_INSECURE_DEPOSIT=1, mirroring
    # GPH_INSECURE_MCP) or the app config sets secure_cookies=False for local
    # plain-HTTP tests. The issued URL itself is always https:// in normal mode.
    http_allowed = _insecure_deposit_allowed() or not hub.config.secure_cookies
    if request.url.scheme != "https" and not http_allowed:
        return _error_response(403, "FORBIDDEN", "Deposit requires HTTPS")
    try:
        try:
            body = await request.json()
        except Exception:
            body = None
        lookup = _lookup_deposit(hub, ticket)
        if lookup is None or lookup[1]:
            # Fail uniformly via the service so the refusal is audited.
            hub.maintenance.redeem_deposit(ticket, source_ip=client_ip(request))
            return _error_response(410, "DEPOSIT_GONE", "Deposit is no longer available")
        action = lookup[0]
        if not isinstance(body, dict):
            raise ValidationError("Deposit body must be a JSON object")
        parsed: Any
        if action == "create_entry":
            parsed = _parse_create_fields(body)
        else:
            parsed = _parse_rotate_value(body)
        result = hub.maintenance.redeem_deposit(
            ticket,
            source_ip=client_ip(request),
            payload=parsed,
            body_action=action,
        )
    except DepositGoneError:
        return _error_response(410, "DEPOSIT_GONE", "Deposit is no longer available")
    except HubLockedError as exc:
        return _error_response(423, exc.code, exc.message)
    except HubError as exc:
        status = {"VALIDATION_ERROR": 400, "NOT_FOUND": 404, "CONFLICT": 409}.get(exc.code, 400)
        return _error_response(status, exc.code, exc.message)
    response_body = {
        "ok": True,
        "action": result.action,
        "entry_id": result.entry.id,
        "entry_name": result.entry.name,
        "entry_type": result.entry.type,
        "revision": result.revision,
        "field": result.field,
        "created": result.created,
        "state": result.entry.state,
    }
    return Response(
        content=json.dumps(response_body, sort_keys=True).encode("utf-8"),
        media_type="application/json",
        headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
    )


__all__ = ["router"]
