"""Owner HTTP API router (API v1): auth, entries, tokens, settings, backup, import."""

from __future__ import annotations

import base64
import contextlib
import json
import re
import tempfile
import threading
import time
import uuid
from pathlib import Path
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Request, Response
from pydantic import BaseModel
from pydantic import ValidationError as PydanticValidationError
from starlette.datastructures import UploadFile as StarletteUploadFile

from .api_deps import (
    CsrfDep,
    FreshCsrfDep,
    FreshDep,
    OwnerDep,
    client_ip,
    get_state,
    is_loopback,
)
from .api_schemas import (
    ApiCallRequest,
    ApiSettingsUpdateRequest,
    BackupNowRequest,
    BootstrapRequest,
    ChangePasswordRequest,
    EntryCreateRequest,
    EntryDeleteRequest,
    EntryUpdateRequest,
    ExpectedRevisionRequest,
    FieldInput,
    ImportConfirmRequest,
    ImportProposeRequest,
    ReauthRequest,
    RecoverRequest,
    RestoreVersionRequest,
    RetirementDecisionRequest,
    RevealRequest,
    SettingsUpdateRequest,
    SshImportKeyRequest,
    SshRunRequest,
    SshSettingsUpdateRequest,
    TokenCreateRequest,
    TokenEndUpdateRequest,
    TokenEntriesUpdateRequest,
    TokenGrantsUpdateRequest,
    TokenRenameRequest,
    UnlockRequest,
)
from .backup import commit_restore, discard_restore, prepare_restore
from .backup_job import overlaps
from .errors import (
    AuthError,
    BackupError,
    HubError,
    HubLockedError,
    NotFoundError,
    ValidationError,
)
from .grants import SCOPES
from .hub_state import STARTUP_MESSAGES, HubState
from .models import ActivityEvent, AgentToken, Entry, Field, ImportProposal, RetirementRequest
from .operations import bool_value, plain_value, secret_text
from .sessions import SessionCredentials
from .tokens import token_state
from .vault import (
    KEY_FILE_ENABLED,
    KEY_FILE_OTHER_PATH,
    KEY_FILE_PATH,
    Vault,
    is_startup_path,
)
from .workers import ENTRANCE, LOCK, OWNER

router = APIRouter(tags=["owner"])
_RESTORE_REQUEST = threading.Lock()

UNATTENDED_START_EXPLANATION = (
    "When this is on, the hub opens the vault by itself each time it starts. Agents with a "
    "valid token can then work after a restart. It signs nobody in: the website always asks "
    "for the owner password. It is off by default."
)
KEY_FILE_EXPLANATION = (
    "Warning: anyone who gets both the key file and the vault data can open the vault. Keep "
    "the key file away from the vault data and the backups."
)
KEY_FILE_LOCK_NOTE = (
    "Lock works at once, but a restart opens the vault again while the key file is on."
)


# ---- helpers -------------------------------------------------------------


def _encode_value(value: str | bytes) -> tuple[str, str]:
    if isinstance(value, bytes):
        return base64.b64encode(value).decode("ascii"), "base64"
    return value, "text"


def _field_dict(
    field: Field, *, include_values: bool, include_versions: bool = False
) -> dict[str, Any]:
    item: dict[str, Any] = {
        "id": field.id,
        "label": field.label,
        "kind": field.kind,
        "description": field.description,
        "has_value": field.has_value,
        "value": None,
        "value_encoding": None,
    }
    if include_values and field.value is not None:
        encoded, encoding = _encode_value(field.value)
        item["value"] = encoded
        item["value_encoding"] = encoding
    if include_versions:
        versions: list[dict[str, Any]] = []
        for version in field.versions:
            encoded, encoding = _encode_value(version.value)
            versions.append(
                {
                    "version": version.version,
                    "created_at": version.created_at,
                    "value": encoded,
                    "value_encoding": encoding,
                }
            )
        item["versions"] = versions
    return item


def _entry_dict(
    entry: Entry, *, include_values: bool, include_versions: bool = False
) -> dict[str, Any]:
    return {
        "id": entry.id,
        "name": entry.name,
        "aliases": list(entry.aliases),
        "type": entry.type,
        "description": entry.description,
        "usage_notes": entry.usage_notes,
        "environment": entry.environment,
        "allowed_modes": sorted(entry.allowed_modes),
        "state": entry.state,
        "revision": entry.revision,
        "created_at": entry.created_at,
        "updated_at": entry.updated_at,
        "last_used_at": entry.last_used_at,
        "last_used_by_token": entry.last_used_by_token,
        "allowed_token_ids": entry.allowed_token_ids,
        "fields": [
            _field_dict(f, include_values=include_values, include_versions=include_versions)
            for f in entry.fields
        ],
    }


def _token_dict(token: AgentToken) -> dict[str, Any]:
    grants = {scope: bool(token.grants.get(scope, False)) for scope in SCOPES}
    return {
        "id": token.id,
        "name": token.name,
        "entry_scope": token.entry_scope,
        "entry_limit": token.entry_limit,
        "created_at": token.created_at,
        "revoked_at": token.revoked_at,
        "expires_at": token.expires_at,
        "state": token_state(token),
        "last_used_at": token.last_used_at,
        "last_used_entry": token.last_used_entry,
        "grants": grants,
        "granted_scopes": [scope for scope in SCOPES if grants[scope]],
    }


def _retirement_request_dict(item: RetirementRequest) -> dict[str, Any]:
    return {
        "id": item.id,
        "entry_id": item.entry_id,
        "entry_name": item.entry_name,
        "entry_revision": item.entry_revision,
        "token_id": item.token_id,
        "token_name": item.token_name,
        "source_ip": item.source_ip,
        "reason": item.reason,
        "status": item.status,
        "created_at": item.created_at,
        "decided_at": item.decided_at,
        "decided_by": item.decided_by,
        "decision_note": item.decision_note,
    }


def _activity_dict(event: ActivityEvent) -> dict[str, Any]:
    return {
        "id": event.id,
        "occurred_at": event.occurred_at,
        "token_id": event.token_id,
        "token_name": event.token_name,
        "entry_id": event.entry_id,
        "entry_name": event.entry_name,
        "field": event.field,
        "action": event.action,
        "outcome": event.outcome,
        "source_address": event.source_address,
    }


def _fields_to_store(inputs: list[FieldInput]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for field in inputs:
        item: dict[str, Any] = {"label": field.label}
        if field.kind is not None:
            item["kind"] = field.kind
        if field.description is not None:
            item["description"] = field.description
        if field.value is not None and field.value_base64 is not None:
            raise ValidationError("Provide value or value_base64, not both")
        if field.value_base64 is not None:
            try:
                item["value"] = base64.b64decode(field.value_base64, validate=True)
            except Exception:
                raise ValidationError("Field value_base64 is not valid base64") from None
        elif field.value is not None:
            item["value"] = field.value
        out.append(item)
    return out


_HEADER_NAME_PATTERN = re.compile(r"^[A-Za-z0-9!#$%&'*+.^_`|~-]+$")
_BASE_URL_FORBIDDEN = ("\r", "\n")


def _validate_base_url(value: str) -> str:
    from urllib.parse import urlsplit

    cleaned = value.strip()
    if not cleaned:
        raise ValidationError("base_url is required")
    if any(ch in cleaned for ch in _BASE_URL_FORBIDDEN):
        raise ValidationError("base_url must be a single line")
    try:
        parts = urlsplit(cleaned)
    except ValueError:  # its text quotes the address, with any password in it
        raise ValidationError("Base URL is not a valid address") from None
    if parts.scheme.lower() not in {"http", "https"}:
        raise ValidationError("Base URL must use http or https")
    if not parts.hostname:
        raise ValidationError("Base URL must include a host")
    if parts.username or parts.password:
        raise ValidationError("Base URL must not embed credentials")
    return cleaned


def _validate_single_line(value: str, label: str) -> str:
    if any(ch in value for ch in ("\r", "\n", "\x00")):
        raise ValidationError(f"{label} must be a single line")
    return value


def _plain_field(label: str, value: str) -> dict[str, Any]:
    return {"label": label, "kind": "plain", "value": value}


def _api_settings_dict(entry: Entry) -> dict[str, Any]:
    return {
        "base_url": plain_value(entry, "base_url"),
        "attach_mode": (plain_value(entry, "attach_mode") or "bearer").strip().lower(),
        "header_name": plain_value(entry, "header_name")
        or plain_value(entry, "custom_header_name"),
        "header_prefix": plain_value(entry, "header_prefix"),
        "query_param_name": plain_value(entry, "query_param_name") or "api_key",
        "username": plain_value(entry, "username"),
        "allow_writes": bool_value(entry, "allow_writes", default=False),
    }


def _resolve_entry_ref(state: HubState, ref: str) -> Entry:
    try:
        return state.vault.get_entry(ref)
    except NotFoundError:
        return state.vault.get_entry_by_name(ref)


def _ssh_settings_dict(state: HubState, entry_id: str) -> dict[str, Any]:
    entry = state.vault.get_entry(entry_id)
    result: dict[str, Any] = {
        "entry_type": entry.type,
        "allow_sudo": bool_value(entry, "allow_sudo", default=False)
        if entry.type == "ssh_access"
        else False,
    }
    if entry.type == "ssh_access":
        revealed = state.vault.get_entry(entry_id, reveal_secrets=True)
        result["sudo_password_configured"] = bool(secret_text(revealed, "sudo_password"))
    if entry.type == "sudo_linux_admin":
        machine = plain_value(entry, "machine")
        linked_id: str | None = None
        if machine:
            try:
                linked = _resolve_entry_ref(state, machine)
                linked_id = linked.id
            except HubError:
                linked_id = None
        result["linked_ssh_entry"] = machine
        result["linked_ssh_entry_id"] = linked_id
    return result


def _install_cookies(
    response: Response, state: HubState, credentials: SessionCredentials
) -> None:
    secure = state.config.secure_cookies
    max_age = state.config.cookie_max_age_seconds
    response.set_cookie(
        key=state.config.cookie_name,
        value=credentials.session_token,
        max_age=max_age,
        httponly=True,
        secure=secure,
        samesite="lax",
        path="/",
    )
    response.set_cookie(
        key=state.config.csrf_cookie_name,
        value=credentials.csrf_token,
        max_age=max_age,
        httponly=False,
        secure=secure,
        samesite="lax",
        path="/",
    )


def _clear_cookies(response: Response, state: HubState) -> None:
    secure = state.config.secure_cookies
    response.delete_cookie(
        key=state.config.cookie_name,
        path="/",
        secure=secure,
        httponly=True,
        samesite="lax",
    )
    response.delete_cookie(
        key=state.config.csrf_cookie_name,
        path="/",
        secure=secure,
        httponly=False,
        samesite="lax",
    )


def _session_response(
    state: HubState, credentials: SessionCredentials, extra: dict[str, Any] | None = None
) -> Response:
    body: dict[str, Any] = {
        "authenticated": True,
        "csrf_token": credentials.csrf_token,
        "session": {
            "created_at": credentials.record.created_at,
            "last_seen_at": credentials.record.last_seen_at,
            "reauth_at": credentials.record.reauth_at,
            "session_epoch": credentials.record.session_epoch,
        },
    }
    if extra:
        body.update(extra)
    response = Response(content=_json_bytes(body), media_type="application/json")
    _install_cookies(response, state, credentials)
    return response


def _json_bytes(body: dict[str, Any]) -> bytes:
    return json.dumps(body, separators=(",", ":")).encode("utf-8")


def _check_login_rate_limit(state: HubState, request: Request) -> None:
    limit = state.config.login_per_ip_per_minute
    if not state.vault.locked:
        with contextlib.suppress(HubError):
            limit = state.settings.login_limit()
    key = f"login:{client_ip(request)}"
    if not state.login_limiter.allow(key, max_events=limit, window_seconds=60):
        raise HubError("Too many authentication attempts", code="RATE_LIMITED")


def key_file_info(state: HubState) -> dict[str, Any]:
    """Key-file setting and last start, for a signed-in owner only."""
    startup_path = state.config.key_file_path
    info: dict[str, Any] = {
        "enabled": False,
        "path": None,
        "other_path": None,
        "configured_path": str(startup_path) if startup_path is not None else None,
        "used_at_restart": False,
        "last_start": {
            "status": state.startup_status,
            "message": STARTUP_MESSAGES[state.startup_status],
        },
    }
    if state.vault.locked:
        return info
    data = state.vault.key_file_setting()
    info["enabled"] = data.get(KEY_FILE_ENABLED) == "1"
    info["path"] = data.get(KEY_FILE_PATH)
    info["other_path"] = data.get(KEY_FILE_OTHER_PATH)
    info["used_at_restart"] = bool(
        info["enabled"]
        and info["path"]
        and startup_path is not None
        and is_startup_path(info["path"], startup_path)
    )
    return info


def save_key_file_setting(state: HubState, enabled: bool, path: str | None) -> None:
    """Turn automatic opening on or off. The startup path itself comes only from
    ``GPH_KEY_FILE_PATH`` and is never changed here."""
    folder = state.backups.folder

    def check(chosen: Path) -> None:
        # A path with a null byte is refused later, like every other that cannot exist.
        if folder and "\0" not in str(chosen) and overlaps(chosen.parent, folder):
            raise ValidationError(
                "The folder of the key file must be separate from the backup folder. Anyone "
                "who gets both can open the vault. Choose another path. The startup setting "
                "was not changed."
            )

    chosen = path or state.vault.key_file_setting().get(KEY_FILE_PATH)
    state.vault.set_key_file_enabled(
        enabled, chosen or state.config.key_file_path, check=check
    )


def _settings_dict(state: HubState) -> dict[str, Any]:
    settings = state.settings.get()
    return {
        **settings.to_dict(),
        "link_lifetime_min_seconds": 15,
        "link_lifetime_max_seconds": 300,
        "key_file": key_file_info(state),
        "unattended_start_explanation": UNATTENDED_START_EXPLANATION,
        "key_file_explanation": KEY_FILE_EXPLANATION,
        "key_file_lock_note": KEY_FILE_LOCK_NOTE,
        "automatic_backup": state.backups.info(),
    }


async def _json_body(request: Request, model: type[BaseModel]) -> Any:
    try:
        payload = await request.json()
    except Exception:
        raise HubError("Invalid JSON body", code="VALIDATION_ERROR") from None
    try:
        return model.model_validate(payload)
    except PydanticValidationError:
        raise HubError("Request validation failed", code="VALIDATION_ERROR") from None


# ---- bootstrap and auth --------------------------------------------------


@router.get("/bootstrap/status")
def bootstrap_status(request: Request) -> dict[str, Any]:
    state = get_state(request)
    first_run, blocked = state.vault.first_run, state.vault.blocked_by
    return {
        "configured": not first_run,
        "locked": state.vault.locked,
        "bootstrap_allowed": first_run and is_loopback(request),
        "blocked_by": blocked.code if blocked else None,
    }


@router.post("/bootstrap", status_code=201)
def bootstrap(request: Request, body: BootstrapRequest) -> dict[str, Any]:
    state = get_state(request)
    state.vault.check_files()
    if not state.vault.first_run:
        raise HubError("Hub is already configured", code="ALREADY_CONFIGURED")
    if not is_loopback(request):
        raise HubError("First-run setup is only allowed from loopback", code="FORBIDDEN")
    if not body.confirm_recovery_key_stored:
        raise ValidationError("Confirm that the recovery key was stored offline first")
    vault, recovery_key = Vault.create(state.vault.db_path, body.password)
    state.replace_vault(vault)
    return {
        "configured": True,
        "recovery_key": recovery_key,
        "recovery_key_shown_once": True,
        "locked": False,
    }


@router.post("/auth/unlock")
@ENTRANCE
def unlock(request: Request, body: UnlockRequest) -> Response:
    state = get_state(request)
    _check_login_rate_limit(state, request)
    credentials = state.sessions.sign_in(body.password)
    return _session_response(state, credentials)


@router.get("/auth/status")
def auth_status(request: Request) -> dict[str, Any]:
    state = get_state(request)
    first_run, blocked = state.vault.first_run, state.vault.blocked_by
    configured = not first_run
    locked = first_run or state.vault.locked
    authenticated = False
    reauth_required: bool | None = None
    token = request.cookies.get(state.config.cookie_name)
    if configured and not locked and token:
        try:
            state.sessions.verify(token, touch=False)
            authenticated = True
            reauth_required = state.sessions.requires_reauth(token)
        except (AuthError, HubLockedError):
            authenticated = False
    return {
        "configured": configured,
        "locked": locked,
        "authenticated": authenticated,
        "reauth_required": reauth_required,
        "bootstrap_allowed": first_run and is_loopback(request),
        "blocked_by": blocked.code if blocked else None,
    }


@router.post("/auth/reauth")
def reauth(
    request: Request,
    body: ReauthRequest,
    ctx: OwnerDep,
) -> dict[str, Any]:
    del ctx
    state = get_state(request)
    _check_login_rate_limit(state, request)
    state.vault.verify_password(body.password)
    token = request.cookies.get(state.config.cookie_name)
    assert token is not None
    record = state.sessions.mark_reauthenticated(token)
    return {"reauthenticated": True, "reauth_at": record.reauth_at}


@router.post("/auth/lock")
@LOCK
def lock(request: Request) -> Response:
    state = get_state(request)
    token = request.cookies.get(state.config.cookie_name)
    if not token:
        raise AuthError("Authentication required")
    # From memory, so that nothing can hold up Lock.
    state.sessions.recall(token, request.headers.get("X-CSRF-Token") or "")
    # This ends every session. Their rows go away when the vault is opened again.
    state.vault.lock()
    response = Response(content=_json_bytes({"locked": True}), media_type="application/json")
    _clear_cookies(response, state)
    return response


@router.post("/auth/logout")
def logout(request: Request, ctx: CsrfDep) -> Response:
    state = get_state(request)
    state.sessions.delete(ctx.session_token)
    response = Response(
        content=_json_bytes({"authenticated": False}), media_type="application/json"
    )
    _clear_cookies(response, state)
    return response


@router.post("/auth/change-password")
def change_password(
    request: Request,
    body: ChangePasswordRequest,
    ctx: FreshCsrfDep,
) -> dict[str, Any]:
    del ctx
    state = get_state(request)
    state.vault.change_password(body.old_password, body.new_password)
    return {"changed": True}


@router.post("/auth/recover")
@ENTRANCE
def recover(request: Request, body: RecoverRequest) -> Response:
    state = get_state(request)
    new_recovery_key = state.vault.recover(body.recovery_key, body.new_password)
    response = Response(
        content=_json_bytes(
            {
                "recovered": True,
                "recovery_key": new_recovery_key,
                "recovery_key_shown_once": True,
                "sessions_ended": True,
                "locked": True,
            }
        ),
        media_type="application/json",
    )
    _clear_cookies(response, state)
    return response


# ---- entries -------------------------------------------------------------


@router.get("/entry-types")
def list_entry_types(_: OwnerDep) -> dict[str, Any]:
    from .types import all_types

    return {
        "types": [
            {
                "name": entry_type.name,
                "display_name": entry_type.display_name,
                "fields": [
                    {
                        "label": fs.label,
                        "kind": fs.kind,
                        "required": fs.required,
                        "description": fs.description,
                        "default": fs.default,
                    }
                    for fs in entry_type.fields
                ],
                "default_modes": dict(entry_type.default_modes),
                "guidance": entry_type.guidance,
                "actions": list(entry_type.actions),
                "command_templates": dict(entry_type.command_templates),
            }
            for entry_type in all_types()
        ]
    }


@router.get("/entries")
def list_entries(
    request: Request, _: OwnerDep, include_retired: bool = False
) -> dict[str, Any]:
    state = get_state(request)
    entries = state.vault.list_entries(include_retired=include_retired)
    return {
        "entries": [
            _entry_dict(entry, include_values=False, include_versions=False) for entry in entries
        ]
    }


@router.post("/entries", status_code=201)
def create_entry(
    request: Request,
    body: EntryCreateRequest,
    _: CsrfDep,
) -> dict[str, Any]:
    state = get_state(request)
    entry = state.vault.create_entry(
        name=body.name,
        entry_type=body.entry_type,
        fields=_fields_to_store(body.fields),
        aliases=list(body.aliases),
        description=body.description,
        usage_notes=body.usage_notes,
        environment=body.environment,
        allowed_modes=set(body.allowed_modes) if body.allowed_modes is not None else None,
        allowed_token_ids=body.allowed_token_ids,
        state=body.state,
    )
    return {"entry": _entry_dict(entry, include_values=True)}


@router.get("/entries/{entry_id}")
def get_entry(request: Request, entry_id: str, _: OwnerDep) -> dict[str, Any]:
    state = get_state(request)
    entry = state.vault.get_entry(entry_id, reveal_secrets=False)
    return {"entry": _entry_dict(entry, include_values=True, include_versions=False)}


@router.patch("/entries/{entry_id}")
def update_entry(
    request: Request,
    entry_id: str,
    body: EntryUpdateRequest,
    _: CsrfDep,
) -> dict[str, Any]:
    state = get_state(request)
    kwargs: dict[str, Any] = {
        "expected_revision": body.expected_revision,
        "clear_environment": body.clear_environment,
        "clear_allowed_token_ids": body.clear_allowed_token_ids,
    }
    if body.name is not None:
        kwargs["name"] = body.name
    if body.aliases is not None:
        kwargs["aliases"] = list(body.aliases)
    if body.description is not None:
        kwargs["description"] = body.description
    if body.usage_notes is not None:
        kwargs["usage_notes"] = body.usage_notes
    if body.environment is not None:
        kwargs["environment"] = body.environment
    if body.allowed_modes is not None:
        kwargs["allowed_modes"] = set(body.allowed_modes)
    if body.allowed_token_ids is not None:
        kwargs["allowed_token_ids"] = body.allowed_token_ids
    if body.fields is not None:
        kwargs["fields"] = _fields_to_store(body.fields)
    if body.remove_fields is not None:
        kwargs["remove_fields"] = list(body.remove_fields)
    entry = state.vault.update_entry(entry_id, **kwargs)
    return {"entry": _entry_dict(entry, include_values=True)}


@router.post("/entries/{entry_id}/retire")
def retire_entry(
    request: Request,
    entry_id: str,
    body: ExpectedRevisionRequest,
    _: CsrfDep,
) -> dict[str, Any]:
    state = get_state(request)
    entry = state.vault.retire_entry(entry_id, expected_revision=body.expected_revision)
    return {"entry": _entry_dict(entry, include_values=True)}


@router.post("/entries/{entry_id}/delete")
def delete_entry(
    request: Request,
    entry_id: str,
    body: EntryDeleteRequest,
    _: FreshCsrfDep,
) -> dict[str, Any]:
    """Delete a retired entry for good. Backups made before this still hold it."""
    state = get_state(request)
    entry = state.vault.delete_entry(
        entry_id, expected_revision=body.expected_revision, confirm_name=body.confirm_name
    )
    return {"deleted": {"id": entry.id, "name": entry.name}}


@router.post("/entries/{entry_id}/reveal")
def reveal_field(
    request: Request,
    entry_id: str,
    body: RevealRequest,
    _: FreshCsrfDep,
) -> dict[str, Any]:
    state = get_state(request)
    entry = state.vault.get_entry(entry_id, reveal_secrets=True)
    field = next((f for f in entry.fields if f.label == body.field), None)
    if field is None or field.value is None:
        raise NotFoundError("Field not found")
    encoded, encoding = _encode_value(field.value)
    return {
        "entry_id": entry.id,
        "field": field.label,
        "kind": field.kind,
        "value": encoded,
        "value_encoding": encoding,
    }


@router.get("/entries/{entry_id}/versions")
def list_versions(
    request: Request,
    entry_id: str,
    _: FreshDep,
    field: str | None = None,
) -> dict[str, Any]:
    state = get_state(request)
    entry = state.vault.get_entry(entry_id, reveal_secrets=True)
    fields = entry.fields
    if field is not None:
        matched = next((f for f in fields if f.label == field), None)
        if matched is None:
            raise NotFoundError("Field not found")
        fields = [matched]
    result: list[dict[str, Any]] = []
    for item in fields:
        if item.kind != "secret":
            if field is not None:
                raise ValidationError("Only secret fields keep versions")
            continue
        serialized = _field_dict(item, include_values=False, include_versions=True)
        result.append({"field": item.label, "versions": serialized["versions"]})
    return {"entry_id": entry.id, "fields": result}


@router.post("/entries/{entry_id}/versions/restore")
def restore_version(
    request: Request,
    entry_id: str,
    body: RestoreVersionRequest,
    _: FreshCsrfDep,
) -> dict[str, Any]:
    state = get_state(request)
    entry = state.vault.restore_version(
        entry_id,
        field_label=body.field_label,
        version=body.version,
        expected_revision=body.expected_revision,
    )
    return {"entry": _entry_dict(entry, include_values=True)}


# ---- operations ----------------------------------------------------------


@router.post("/entries/{entry_id}/ssh/generate-key")
async def ssh_generate_key(
    request: Request,
    entry_id: str,
    body: ExpectedRevisionRequest,
    _: CsrfDep,
) -> dict[str, Any]:
    state = get_state(request)
    return await state.ssh_ops.generate_key(
        entry_id, expected_revision=body.expected_revision
    )


@router.post("/entries/{entry_id}/ssh/import-key")
async def ssh_import_key(
    request: Request,
    entry_id: str,
    body: SshImportKeyRequest,
    _: CsrfDep,
) -> dict[str, Any]:
    state = get_state(request)
    return await state.ssh_ops.import_key(
        entry_id, body.private_key, expected_revision=body.expected_revision
    )


@router.post("/entries/{entry_id}/ssh/test-connection")
async def ssh_test_connection(
    request: Request,
    entry_id: str,
    _: CsrfDep,
) -> dict[str, Any]:
    state = get_state(request)
    return await state.ssh_ops.test_connection(entry_id)


@router.get("/entries/{entry_id}/ssh/host-key")
async def ssh_host_key_status(
    request: Request, entry_id: str, _: OwnerDep
) -> dict[str, Any]:
    state = get_state(request)
    return await state.ssh_ops.host_key_status(entry_id)


@router.post("/entries/{entry_id}/ssh/accept-host-key")
async def ssh_accept_host_key(
    request: Request,
    entry_id: str,
    _: CsrfDep,
) -> dict[str, Any]:
    state = get_state(request)
    return await state.ssh_ops.accept_new_host_key(entry_id)


@router.patch("/entries/{entry_id}/api-settings")
def update_api_settings(
    request: Request,
    entry_id: str,
    body: ApiSettingsUpdateRequest,
    _: CsrfDep,
) -> dict[str, Any]:
    state = get_state(request)
    entry = state.vault.get_entry(entry_id)
    if entry.type != "api_key_or_token":
        raise ValidationError("API operation settings apply only to API key or token entries")
    fields: list[dict[str, Any]] = []
    if body.base_url is not None:
        fields.append(_plain_field("base_url", _validate_base_url(body.base_url)))
    effective_mode = (
        body.attach_mode
        if body.attach_mode is not None
        else (plain_value(entry, "attach_mode") or "bearer").strip().lower()
    )
    if effective_mode not in {"bearer", "basic", "header", "query"}:
        raise ValidationError("Unknown attach_mode for entry")
    if body.attach_mode is not None:
        fields.append(_plain_field("attach_mode", body.attach_mode))
    if body.header_name is not None:
        clean_header = _validate_single_line(body.header_name, "header_name").strip()
        if clean_header and not _HEADER_NAME_PATTERN.match(clean_header):
            raise ValidationError("header_name is not a valid HTTP header name")
        fields.append(_plain_field("header_name", clean_header))
    if body.header_prefix is not None:
        fields.append(
            _plain_field(
                "header_prefix", _validate_single_line(body.header_prefix, "header_prefix")
            )
        )
    if body.query_param_name is not None:
        clean_param = _validate_single_line(
            body.query_param_name, "query_param_name"
        ).strip()
        if any(ch.isspace() or ch in {"&", "#", "="} for ch in clean_param):
            raise ValidationError("query_param_name is not a valid query parameter name")
        fields.append(_plain_field("query_param_name", clean_param))
    if body.username is not None:
        fields.append(
            _plain_field("username", _validate_single_line(body.username, "username"))
        )
    if body.allow_writes is not None:
        fields.append(_plain_field("allow_writes", "true" if body.allow_writes else "false"))
    effective_header_name = (
        plain_value(entry, "header_name") or plain_value(entry, "custom_header_name") or ""
    )
    if body.header_name is not None:
        effective_header_name = body.header_name.strip()
    if effective_mode == "header" and not effective_header_name.strip():
        raise ValidationError("header_name is required when attach_mode is header")
    updated = state.vault.update_entry(
        entry_id,
        expected_revision=body.expected_revision,
        fields=fields,
    )
    return {
        "entry": _entry_dict(updated, include_values=True),
        "api_settings": _api_settings_dict(updated),
    }


@router.patch("/entries/{entry_id}/ssh-settings")
def update_ssh_settings(
    request: Request,
    entry_id: str,
    body: SshSettingsUpdateRequest,
    _: CsrfDep,
) -> dict[str, Any]:
    state = get_state(request)
    entry = state.vault.get_entry(entry_id)
    fields: list[dict[str, Any]] = []
    if entry.type == "ssh_access":
        if body.linked_ssh_entry is not None:
            raise ValidationError("linked_ssh_entry applies only to sudo/Linux admin entries")
        if body.allow_sudo is not None:
            fields.append(_plain_field("allow_sudo", "true" if body.allow_sudo else "false"))
        if body.sudo_password is not None and body.sudo_password != "":
            fields.append(
                {
                    "label": "sudo_password",
                    "kind": "secret",
                    "value": body.sudo_password,
                }
            )
    elif entry.type == "sudo_linux_admin":
        if body.allow_sudo is not None or body.sudo_password is not None:
            raise ValidationError(
                "allow_sudo and sudo_password apply only to SSH access entries"
            )
        if body.linked_ssh_entry is not None:
            ref = body.linked_ssh_entry.strip()
            if not ref:
                raise ValidationError("linked_ssh_entry is required")
            try:
                linked = _resolve_entry_ref(state, ref)
            except NotFoundError:
                raise ValidationError("linked SSH access entry was not found") from None
            if linked.type != "ssh_access" or linked.state != "active":
                raise ValidationError("linked entry must be an active SSH access entry")
            fields.append(_plain_field("machine", linked.name))
    else:
        raise ValidationError("SSH settings apply only to SSH access or sudo/Linux admin entries")
    with state.vault.change():
        updated = state.vault.update_entry(
            entry_id,
            expected_revision=body.expected_revision,
            fields=fields,
        )
        ssh_settings = _ssh_settings_dict(state, entry_id)
    return {
        "entry": _entry_dict(updated, include_values=True),
        "ssh_settings": ssh_settings,
    }


@router.post("/entries/{entry_id}/api-call")
async def owner_call_api(
    request: Request,
    entry_id: str,
    body: ApiCallRequest,
    _: CsrfDep,
) -> dict[str, Any]:
    state = get_state(request)
    return await state.api_call.call_api(
        entry_id,
        field=body.field,
        method=body.method,
        path=body.path,
        query=body.query,
        headers=body.headers,
        body=body.body,
        source_address=client_ip(request),
    )


@router.post("/entries/{entry_id}/ssh-run")
async def owner_ssh_run(
    request: Request,
    entry_id: str,
    body: SshRunRequest,
    _: CsrfDep,
) -> dict[str, Any]:
    state = get_state(request)
    return await state.ssh_ops.ssh_run(
        entry_id,
        body.command,
        sudo=body.sudo,
        timeout_seconds=body.timeout_seconds,
        source_address=client_ip(request),
    )


# ---- tokens --------------------------------------------------------------


@router.get("/tokens")
def list_tokens(request: Request, _: OwnerDep) -> dict[str, Any]:
    state = get_state(request)
    return {"tokens": [_token_dict(t) for t in state.vault.list_tokens()]}


@router.post("/tokens", status_code=201)
def create_token(
    request: Request,
    body: TokenCreateRequest,
    _: CsrfDep,
) -> dict[str, Any]:
    state = get_state(request)
    token, raw_token = state.vault.create_token(
        body.name,
        entry_scope=body.entry_scope,
        entry_limit=body.entry_limit,
        grants=list(body.grants) if body.grants is not None else None,
        expires_in_days=body.expires_in_days,
    )
    return {"token": _token_dict(token), "raw_token": raw_token, "raw_token_shown_once": True}


@router.get("/tokens/{token_id}")
def get_token(request: Request, token_id: str, _: OwnerDep) -> dict[str, Any]:
    state = get_state(request)
    return {"token": _token_dict(state.vault.get_token(token_id))}


@router.patch("/tokens/{token_id}/grants")
def update_token_grants(
    request: Request,
    token_id: str,
    body: TokenGrantsUpdateRequest,
    _: CsrfDep,
) -> dict[str, Any]:
    state = get_state(request)
    token = state.vault.set_token_grants(token_id, dict(body.grants))
    return {"token": _token_dict(token)}


@router.patch("/tokens/{token_id}/name")
def rename_token(
    request: Request,
    token_id: str,
    body: TokenRenameRequest,
    _: CsrfDep,
) -> dict[str, Any]:
    state = get_state(request)
    return {"token": _token_dict(state.vault.rename_token(token_id, body.name))}


@router.patch("/tokens/{token_id}/entries")
def update_token_entries(
    request: Request,
    token_id: str,
    body: TokenEntriesUpdateRequest,
    _: CsrfDep,
) -> dict[str, Any]:
    state = get_state(request)
    token = state.vault.set_token_entries(
        token_id, entry_scope=body.entry_scope, entry_limit=body.entry_limit
    )
    return {"token": _token_dict(token)}


@router.patch("/tokens/{token_id}/expiry")
def update_token_end(
    request: Request,
    token_id: str,
    body: TokenEndUpdateRequest,
    _: CsrfDep,
) -> dict[str, Any]:
    state = get_state(request)
    return {"token": _token_dict(state.vault.set_token_end(token_id, body.expires_in_days))}


@router.post("/tokens/{token_id}/revoke")
def revoke_token(request: Request, token_id: str, _: CsrfDep) -> dict[str, Any]:
    state = get_state(request)
    token = state.vault.revoke_token(token_id)
    return {"token": _token_dict(token)}


# ---- retirement requests (owner queue) -----------------------------------


def _retirement_counts(state: HubState) -> dict[str, int]:
    requests = state.maintenance.list_retirement_requests()
    return {
        "pending": sum(1 for item in requests if item.status == "pending"),
        "approved": sum(1 for item in requests if item.status == "approved"),
        "rejected": sum(1 for item in requests if item.status == "rejected"),
    }


@router.get("/retirement-requests")
def list_retirement_requests(
    request: Request,
    _: OwnerDep,
    status: str | None = None,
) -> dict[str, Any]:
    state = get_state(request)
    items = state.maintenance.list_retirement_requests(status=status)
    return {
        "requests": [_retirement_request_dict(item) for item in items],
        "counts": _retirement_counts(state),
    }


@router.get("/retirement-requests/{request_id}")
def get_retirement_request(request: Request, request_id: str, _: OwnerDep) -> dict[str, Any]:
    state = get_state(request)
    return {"request": _retirement_request_dict(
        state.maintenance.get_retirement_request(request_id)
    )}


def _decide_retirement(
    request: Request, request_id: str, *, approve: bool, note: str | None
) -> dict[str, Any]:
    state = get_state(request)
    with state.vault.change():
        decided = state.maintenance.decide_retirement(request_id, approve=approve, note=note)
        entry = state.vault.get_entry(decided.entry_id)
    return {
        "request": _retirement_request_dict(decided),
        "entry": _entry_dict(entry, include_values=False),
    }


@router.post("/retirement-requests/{request_id}/decide")
def decide_retirement(
    request: Request,
    request_id: str,
    body: RetirementDecisionRequest,
    _: CsrfDep,
) -> dict[str, Any]:
    return _decide_retirement(request, request_id, approve=body.approve, note=body.note)


@router.post("/retirement-requests/{request_id}/approve")
def approve_retirement(
    request: Request,
    request_id: str,
    body: RetirementDecisionRequest,
    _: CsrfDep,
) -> dict[str, Any]:
    return _decide_retirement(request, request_id, approve=True, note=body.note)


@router.post("/retirement-requests/{request_id}/reject")
def reject_retirement(
    request: Request,
    request_id: str,
    body: RetirementDecisionRequest,
    _: CsrfDep,
) -> dict[str, Any]:
    return _decide_retirement(request, request_id, approve=False, note=body.note)


# ---- activity ------------------------------------------------------------


@router.get("/activity")
def list_activity(request: Request, _: OwnerDep, limit: int = 200) -> dict[str, Any]:
    state = get_state(request)
    if limit < 1 or limit > 1000:
        raise ValidationError("limit must be between 1 and 1000")
    return {"activity": [_activity_dict(e) for e in state.vault.list_activity(limit=limit)]}


# ---- settings ------------------------------------------------------------


@router.get("/settings")
def get_settings(request: Request, _: OwnerDep) -> dict[str, Any]:
    state = get_state(request)
    return {"settings": _settings_dict(state)}


@router.patch("/settings")
def update_settings(
    request: Request,
    body: SettingsUpdateRequest,
    _: CsrfDep,
) -> dict[str, Any]:
    state = get_state(request)
    updates: dict[str, Any] = {}
    if body.server_instructions is not None:
        updates["server_instructions"] = body.server_instructions
    if body.link_lifetime_seconds is not None:
        updates["link_lifetime_seconds"] = body.link_lifetime_seconds
    if body.address_binding_enabled is not None:
        updates["address_binding_enabled"] = body.address_binding_enabled
    if body.show_owner_only_metadata is not None:
        updates["show_owner_only_metadata"] = body.show_owner_only_metadata
    if body.limits is not None:
        updates["limits"] = body.limits
    if updates:
        state.settings.update(**updates)
    if body.key_file_enabled is not None:
        save_key_file_setting(state, body.key_file_enabled, body.key_file_path)
    return {"settings": _settings_dict(state)}


# ---- backup / restore ----------------------------------------------------


@router.get("/backup")
def download_backup(request: Request, _: FreshDep) -> Response:
    state = get_state(request)
    data = state.vault.create_backup()
    return Response(
        content=data,
        media_type="application/octet-stream",
        headers={"Content-Disposition": 'attachment; filename="giljo-aph-backup.gphbackup"'},
    )


@router.post("/backup/now")
def back_up_now(request: Request, body: BackupNowRequest, _: CsrfDep) -> dict[str, Any]:
    """Save a backup in the mounted backup folder. Shows nothing from the vault."""
    state = get_state(request)
    state.backups.back_up_now(confirm_folder=body.confirm_folder)
    return {"automatic_backup": state.backups.info()}


def _authenticate_restore_owner(request: Request) -> None:
    """Same owner fresh+CSRF gate as authenticate(), but without touching the
    session row so a refused restore leaves the existing vault files untouched."""
    state = get_state(request)
    token = request.cookies.get(state.config.cookie_name)
    if not token:
        raise AuthError("Authentication required")
    state.sessions.verify(token, touch=False)
    csrf = request.headers.get("X-CSRF-Token")
    if not state.sessions.verify_csrf(token, csrf or ""):
        raise HubError("CSRF check failed", code="CSRF_FAILED")
    if state.sessions.requires_reauth(token):
        raise HubError("Fresh authentication required", code="REAUTH_REQUIRED")


def _may_restore(request: Request) -> bool:
    """Refuse before the upload is read. Returns if a vault was there at that moment."""
    state = get_state(request)
    # First, so a refused upload leaves no new file beside the recovery files.
    state.vault.check_files()
    existed_at_start = not state.vault.first_run
    if existed_at_start:
        _authenticate_restore_owner(request)
    elif not is_loopback(request):
        raise HubError("Restore on a clean host is only allowed from loopback", code="FORBIDDEN")
    return existed_at_start


@router.post("/backup/restore")
async def restore_backup(request: Request) -> Response:
    state = get_state(request)
    existed_at_start = await OWNER.run(_may_restore, request)
    content_type = request.headers.get("content-type", "")
    password: str | None = None
    recovery_key: str | None = None
    confirmed = False
    if content_type.startswith("multipart/form-data"):
        form = await request.form()
        upload = form.get("file")
        if not isinstance(upload, StarletteUploadFile):
            raise ValidationError("A backup file part named 'file' is required")
        data = await upload.read()
        raw_password = form.get("password")
        raw_recovery = form.get("recovery_key")
        password = raw_password if isinstance(raw_password, str) and raw_password else None
        recovery_key = (
            raw_recovery if isinstance(raw_recovery, str) and raw_recovery else None
        )
        confirm_value = form.get("confirm")
        confirmed = isinstance(confirm_value, str) and confirm_value == "1"
    else:
        data = await request.body()
        password = request.headers.get("X-Backup-Password") or None
        recovery_key = request.headers.get("X-Backup-Recovery-Key") or None
        confirmed = request.headers.get("X-Backup-Confirm") == "1"

    if len(data) > state.config.max_body_bytes:
        raise HubError("Backup upload is too large", code="PAYLOAD_TOO_LARGE")
    if not password and not recovery_key:
        raise ValidationError("A backup password or recovery key is required")
    return await OWNER.run(
        _restore, request, data, password, recovery_key, confirmed, existed_at_start
    )


def _restore(
    request: Request,
    data: bytes,
    password: str | None,
    recovery_key: str | None,
    confirmed: bool,
    existed_at_start: bool,
) -> Response:
    state = get_state(request)
    db_path = state.vault.db_path
    prepared = None
    # Made before anything is replaced, so that the owner can sign in after every end.
    fresh = Vault(db_path)
    with _RESTORE_REQUEST:
        def check_existing_gate() -> bool:
            state.vault.check_files()
            exists_now = not state.vault.first_run
            if exists_now or existed_at_start:
                _authenticate_restore_owner(request)
                if not confirmed:
                    raise HubError(
                        "Explicit confirmation is required to replace an existing vault",
                        code="CONFIRM_REQUIRED",
                    )
                return True
            if not is_loopback(request):
                raise HubError(
                    "Restore on a clean host is only allowed from loopback",
                    code="FORBIDDEN",
                )
            return False

        # Recheck the target state immediately before doing any work so a clean
        # host that gained a vault during the awaited upload cannot be replaced
        # without fresh owner auth, CSRF and explicit confirmation.
        check_existing_gate()
        try:
            prepared = prepare_restore(
                data,
                db_path,
                password=password,
                recovery_key=recovery_key if password is None else None,
            )
            # Recheck again immediately before locking and swapping.
            allow_replace = check_existing_gate()
            old = state.vault
            locked_here = not old.locked
            # Not only locked: a sign-in that runs now would open the old files again.
            old.retire()
            try:
                commit_restore(prepared, allow_replace=allow_replace)
            except BackupError as exc:
                details = dict(exc.details)
                details["vault_locked"] = state.vault.locked
                if locked_here:
                    details["sessions_ended"] = True
                raise BackupError(exc.message, code=exc.code, details=details) from exc
            finally:
                if state.vault is old:  # else a first-run setup was faster
                    state.replace_vault(fresh)
        finally:
            if prepared is not None:
                discard_restore(prepared)
    response = Response(
        content=_json_bytes({"restored": True, "locked": True, "sessions_ended": True}),
        media_type="application/json",
    )
    _clear_cookies(response, state)
    return response


# ---- import --------------------------------------------------------------


def _store_proposals(
    state: HubState, proposals: list[ImportProposal]
) -> tuple[str, list[dict[str, Any]]]:
    preview = state.vault.import_preview(proposals)
    state.purge_import_proposals()
    import_id = str(uuid.uuid4())
    state.import_proposals[import_id] = (proposals, time.time())
    return import_id, preview


async def _import_body(request: Request) -> Any:
    """The form with the uploaded files, or the checked JSON body."""
    if request.headers.get("content-type", "").startswith("multipart/form-data"):
        return await request.form()
    return await _json_body(request, ImportProposeRequest)


@router.post("/import/propose")
def propose_import(
    request: Request, _: CsrfDep, body: Annotated[Any, Depends(_import_body)]
) -> dict[str, Any]:
    state = get_state(request)
    if not isinstance(body, ImportProposeRequest):
        form = body
        uploads = form.getlist("files")
        if not uploads:
            single = form.get("file")
            if single is not None:
                uploads = [single]
        valid = [u for u in uploads if isinstance(u, StarletteUploadFile)]
        if not valid:
            raise ValidationError("At least one uploaded file is required")
        proposals: list[ImportProposal] = []
        with tempfile.TemporaryDirectory(prefix="gph-import-") as tmp:
            tmp_path = Path(tmp)
            paths: list[Path | str] = []
            used: set[str] = set()
            for index, upload in enumerate(valid):
                filename = Path(upload.filename or f"upload-{index}").name
                if not filename or filename in {".", ".."}:
                    filename = f"upload-{index}"
                if filename in used:
                    filename = f"{index}-{filename}"
                used.add(filename)
                data = upload.file.read()
                if len(data) > state.config.max_body_bytes:
                    raise HubError("Uploaded file is too large", code="PAYLOAD_TOO_LARGE")
                target = tmp_path / filename
                target.write_bytes(data)
                paths.append(target)
            proposals = state.vault.import_scan_files(paths)
    else:
        if body.directory is not None:
            directory = Path(body.directory)
            if not directory.is_dir():
                raise ValidationError("Import directory does not exist")
            proposals = state.vault.import_scan_directory(directory)
        else:
            proposals = state.vault.import_scan_files(list(body.files or []))
    import_id, preview = _store_proposals(state, proposals)
    return {"import_id": import_id, "proposals": preview}


@router.post("/import/{import_id}/confirm")
def confirm_import(
    request: Request,
    import_id: str,
    body: ImportConfirmRequest,
    _: CsrfDep,
) -> dict[str, Any]:
    state = get_state(request)
    state.purge_import_proposals()
    with state.import_proposal(import_id) as proposals:
        result = state.vault.import_apply(proposals, confirm=body.confirm)
    return {
        "created": result.created,
        "updated": result.updated,
        "skipped": result.skipped,
        "retired": result.retired,
    }
