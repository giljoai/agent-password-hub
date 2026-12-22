"""Streamable HTTP MCP server for the Giljo Agent Password HUB.

The server exposes discovery tools (``search``, ``get_entry``) and hub-side use tools
(``use_secret``, ``run_with_secret``, ``call_api``, ``ssh_run``). No tool ever returns a
secret value.
Authentication is a static bearer token checked on every HTTP request and again in
every tool call against the core token store.
"""

from __future__ import annotations

import contextlib
import inspect
import json
from collections.abc import Callable, Mapping
from contextvars import ContextVar
from typing import Annotated, Any, cast

from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from mcp.server.transport_security import TransportSecuritySettings
from pydantic import BeforeValidator, WithJsonSchema
from starlette.datastructures import Headers
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

from .approvals import needs_approval, require_approval
from .discovery import entry_ip_address
from .errors import (
    DatabaseBusyError,
    HubError,
    HubLockedError,
    ValidationError,
    VaultDiskError,
)
from .hub_state import HubState
from .models import AgentToken, Entry
from .run_line import VALID_SHELLS, build_line, check_command, check_env_names, env_name_from_label
from .settings import DEFAULT_SERVER_INSTRUCTIONS
from .tokens import insecure_mcp_enabled
from .types import get_type
from .workers import AGENTS

MCP_SERVER_NAME = "giljo_aph"
MCP_SERVER_VERSION = "0.3.0a1"
# Versioned MCP tool contract. Five discovery/use tools are at 0.2, ``run_with_secret``
# has its own version, and the four scoped maintenance tools are default-off through
# owner grants.
MCP_TOOL_CONTRACT_VERSION = "2026-12-scoped-maintenance-1"
RUN_WITH_SECRET_CONTRACT_VERSION = "2026-12-run-with-secret-1"
MCP_TOOL_CONTRACTS: dict[str, str] = {
    "search": "0.2",
    "get_entry": "0.2",
    "use_secret": "0.2",
    "run_with_secret": RUN_WITH_SECRET_CONTRACT_VERSION,
    "call_api": "0.2",
    "ssh_run": "0.2",
    "create_entry": MCP_TOOL_CONTRACT_VERSION,
    "update_entry_metadata": MCP_TOOL_CONTRACT_VERSION,
    "rotate_secret": MCP_TOOL_CONTRACT_VERSION,
    "request_retirement": MCP_TOOL_CONTRACT_VERSION,
}


def _contract_meta(tool_name: str) -> dict[str, Any]:
    return {
        "contract_version": MCP_TOOL_CONTRACTS.get(tool_name, MCP_SERVER_VERSION),
        "mcp_server_version": MCP_SERVER_VERSION,
    }

HANDLING_RULES = (
    "Run the returned command as given. Never print, echo, log or save the fetched "
    "value, never write it to a file unless the returned command does so, and never "
    "repeat it in a message."
)

CALL_API_BODY_SCHEMA = {
    "anyOf": [
        {"type": "string"},
        {"type": "object"},
        {"type": "array"},
        {"type": "null"},
    ],
    "default": None,
}
CALL_API_FIELD_SCHEMA = {
    "anyOf": [{"type": "string"}, {"type": "null"}],
    "default": None,
}
_INVALID_CALL_API_FIELD = "\x00invalid-call-api-field\x00"


def _coerce_call_api_field(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    return _INVALID_CALL_API_FIELD


CallApiField = Annotated[
    str,
    BeforeValidator(_coerce_call_api_field),
    WithJsonSchema(CALL_API_FIELD_SCHEMA),
]
_NO_CALL_API_FIELD: CallApiField = cast(str, None)


def _bearer_token(authorization: str | None) -> str | None:
    if not authorization:
        return None
    scheme, _, value = authorization.partition(" ")
    if scheme.lower() != "bearer":
        return None
    token = value.strip()
    return token or None


def _hub_from_request(request: Request) -> HubState:
    state_hub = getattr(request.state, "gph_hub", None)
    if isinstance(state_hub, HubState):
        return state_hub
    return cast(HubState, request.app.state.hub)


def _request_from_context(ctx: Context[Any, Any]) -> Request:
    request = ctx.request_context.request
    if not isinstance(request, Request):
        raise ToolError("AUTH_FAILED: Missing request context")
    return request


def _client_ip(request: Request) -> str | None:
    if request.client is None or not request.client.host:
        return None
    return request.client.host


def _auth(
    ctx: Context[Any, Any], *, verify_unlocked: bool = True
) -> tuple[HubState, Request, str, str, str | None]:
    request = _request_from_context(ctx)
    headers = cast(Mapping[str, str], request.headers)
    raw_token = _bearer_token(headers.get("authorization"))
    if raw_token is None and not insecure_mcp_enabled():
        raise ToolError("AUTH_FAILED: Missing bearer token")
    hub = _hub_from_request(request)
    if raw_token is None:
        return hub, request, "", headers.get("host", ""), _client_ip(request)
    if verify_unlocked:
        try:
            hub.vault.verify_token(raw_token, source_address=_client_ip(request))
        except HubLockedError as exc:
            raise ToolError(f"{exc.code}: {exc.message}") from None
        except HubError as exc:
            raise ToolError(f"{exc.code}: {exc.message}") from None
    return hub, request, raw_token, headers.get("host", ""), _client_ip(request)


def _hub_error_as_tool_error(exc: HubError) -> ToolError:
    return ToolError(f"{exc.code}: {exc.message}")


def _fetchable_entry(
    hub: HubState, raw_token: str, entry: str, source_ip: str | None
) -> tuple[AgentToken, Entry]:
    """The one place that decides if this token may fetch a value of this entry.

    ``use_secret`` and ``run_with_secret`` both call it before they make a link.
    The link service checks the token's scope again when it makes each link.
    """
    token = hub.vault.verify_token(raw_token)
    found = hub.vault.agent_get_entry(raw_token, entry, source_address=source_ip)
    if found.state != "active":
        raise HubError("Entry not found", code="NOT_FOUND")
    if "owner_only" in found.allowed_modes or "fetch" not in found.allowed_modes:
        raise ValidationError("Fetch mode is not enabled for this entry")
    return token, found


def _require_fields(found: Entry, labels: Any) -> None:
    known = {f.label for f in found.fields}
    if any(label not in known for label in labels):
        raise HubError("Field not found", code="NOT_FOUND")


def _env_for_run(found: Entry, env: Any) -> dict[str, str]:
    """Which variable gets which field. Without ``env``: every secret field."""
    if env is None:
        labels = [f.label for f in found.fields if f.kind == "secret"]
        if not labels:
            raise ValidationError("This entry has no secret field")
        names = [env_name_from_label(label) for label in labels]
        if len(set(names)) != len(names):
            raise ValidationError(
                "Two field labels give the same env name. Pass env with a name for each field"
            )
        return dict(zip(names, labels, strict=True))
    if not isinstance(env, dict):
        raise ValidationError("env must be an object of env name to field label")
    if any(not isinstance(label, str) or not label for label in env.values()):
        raise ValidationError("Each env value must be a field label")
    return dict(env)


def _field_labels_from_arguments(fields: Any) -> list[dict[str, Any]]:
    """Turn the MCP ``fields`` argument (labels or label specs) into deposit specs.

    Accepts a list of strings (``["service"]``) or objects (``[{"label": "service"}]``).
    Only labels/kinds/descriptions are accepted from the argument channel; a value
    key is refused so no secret can travel in an MCP argument.
    """
    if fields is None:
        return []
    if not isinstance(fields, list):
        raise ValidationError("fields must be a list of field labels or objects")
    specs: list[dict[str, Any]] = []
    for item in fields:
        if isinstance(item, str):
            specs.append({"label": item})
        elif isinstance(item, dict):
            if "value" in item or "value_base64" in item:
                raise ValidationError(
                    "create_entry does not accept secret values as tool arguments; "
                    "send values in the write-only deposit body"
                )
            unknown = set(item.keys()) - {"label", "kind", "description"}
            if unknown:
                raise ValidationError(
                    f"Unsupported field argument keys: {sorted(unknown)}"
                )
            specs.append(dict(item))
        else:
            raise ValidationError("fields must be a list of field labels or objects")
    return specs


def _metadata_from_arguments(metadata: Any) -> Any:
    """Refuse value-like keys smuggled into the metadata argument of a write tool."""
    if not isinstance(metadata, dict):
        raise ValidationError("metadata must be an object")
    forbidden = {"value", "value_base64", "secret", "password", "token", "fields"}
    leaked = sorted(forbidden & set(metadata.keys()))
    if leaked:
        raise ValidationError(
            "metadata must not carry secret values; send values in the write-only deposit body"
        )
    return metadata


def _deposit_url(request: Request, hub: HubState, path: str) -> str:
    """Build the absolute write-only deposit URL for a ticket path.

    ``deposit_base_url`` (config.extra) may override the scheme and host, e.g. for
    an HTTPS front proxy or a test client. Otherwise the MCP host is used with the
    hub's normal scheme (https unless the explicit insecure test mode is on).
    """
    configured = hub.config.extra.get("deposit_base_url")
    if isinstance(configured, str) and configured.strip():
        return configured.rstrip("/") + path
    return _hub_url(request, hub, path)


def _hub_url(request: Request, hub: HubState, path: str) -> str:
    configured = hub.config.extra.get("public_base_url")
    if isinstance(configured, str) and configured.strip():
        return configured.rstrip("/") + path
    host = request.headers.get("host")
    if not host:
        host = request.url.netloc or "localhost"
    scheme = "http" if insecure_mcp_enabled() else "https"
    return f"{scheme}://{host}{path}"


def _entry_search_payload(entry: Any) -> dict[str, Any]:
    return {
        "id": entry.id,
        "name": entry.name,
        "type": entry.type,
        "description": entry.description,
        "environment": entry.environment,
        "allowed_modes": sorted(entry.allowed_modes),
        "ip_address": entry_ip_address(entry),
    }


def _entry_detail_payload(entry: Any) -> dict[str, Any]:
    fields: list[dict[str, Any]] = []
    for field in entry.fields:
        item: dict[str, Any] = {
            "label": field.label,
            "kind": field.kind,
            "description": field.description,
        }
        if field.kind == "plain":
            value = field.value
            if isinstance(value, bytes):
                value = value.decode("utf-8", errors="replace")
            item["value"] = value
        fields.append(item)
    try:
        entry_type = get_type(entry.type)
        guidance = entry_type.guidance
        display_type = entry_type.display_name
    except HubError:
        guidance = ""
        display_type = entry.type
    how_to_use: list[str] = []
    if "owner_only" in entry.allowed_modes:
        how_to_use.append("This entry is owner-only and cannot be used or fetched by agents.")
    elif "fetch" in entry.allowed_modes:
        how_to_use.append(
            "Use run_with_secret(entry, command, shell) to run a program on this machine "
            "with the secret in its environment. Use use_secret(entry, field, shell) only "
            "when a program needs the value on stdin or as a file. Run the returned "
            "command as given."
        )
    else:
        how_to_use.append("Fetch mode is not enabled for this entry.")
    if guidance:
        how_to_use.append(guidance)
    ask_first = "owner_only" not in entry.allowed_modes and needs_approval(entry)
    if ask_first:
        how_to_use.append(
            "The owner must allow each use of this entry on the hub website. A use fails "
            "with APPROVAL_REQUIRED until then. Ask the owner, then send the same call again."
        )
    return {
        "id": entry.id,
        "name": entry.name,
        "aliases": list(entry.aliases),
        "type": entry.type,
        "type_display_name": display_type,
        "description": entry.description,
        "usage_notes": entry.usage_notes,
        "environment": entry.environment,
        "allowed_modes": sorted(entry.allowed_modes),
        "ip_address": entry_ip_address(entry),
        "revision": entry.revision,
        "fields": fields,
        "ask_first": ask_first,
        "how_to_use": how_to_use,
    }


def create_mcp_server() -> MCPServer:
    """Build the MCP server with its agent tools."""
    server = MCPServer(
        name=MCP_SERVER_NAME,
        version=MCP_SERVER_VERSION,
        instructions=DEFAULT_SERVER_INSTRUCTIONS,
        log_level="ERROR",
    )

    def tool(name: str, **options: Any) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
        """Register a tool. A normal function runs in a worker thread, because it waits
        for the database. An async one has to use AGENTS for each such step itself."""

        def register(func: Callable[..., Any]) -> Callable[..., Any]:
            return server.tool(name=name, **options)(
                func if inspect.iscoroutinefunction(func) else AGENTS(func)
            )

        return register

    @tool(
        name="search",
        description=(
            "Forgiving, case-insensitive search over entry names, aliases, descriptions, "
            "usage notes and plain field labels. Returns ranked entry metadata with no "
            "values, including the explicit last-known ip_address field when set."
        ),
    )
    def search(query: str, ctx: Context[Any, Any]) -> str:
        hub, _request, raw_token, _host, source_ip = _auth(ctx)
        try:
            entries = hub.vault.agent_search(raw_token, query, source_address=source_ip)
        except HubError as exc:
            raise _hub_error_as_tool_error(exc) from None
        return json.dumps(
            {"results": [_entry_search_payload(entry) for entry in entries]},
            sort_keys=True,
        )

    @tool(
        name="get_entry",
        description=(
            "Return the full non-secret detail of one active entry: plain fields, field "
            "labels and descriptions, usage notes, allowed modes, the explicit last-known "
            "ip_address value and how to use it. Secret values are never returned."
        ),
    )
    def get_entry(entry: str, ctx: Context[Any, Any]) -> str:
        hub, _request, raw_token, _host, source_ip = _auth(ctx)
        try:
            found = hub.vault.agent_get_entry(raw_token, entry, source_address=source_ip)
        except HubError as exc:
            raise _hub_error_as_tool_error(exc) from None
        return json.dumps(_entry_detail_payload(found), sort_keys=True)

    @tool(
        name="use_secret",
        description=(
            "Issue a one-time fetch link for a field of a fetch-enabled active entry. "
            "Returns a ready-to-run command template for the entry type and shell "
            "(bash or powershell with curl.exe), the link expiry and handling rules. "
            "The secret value is not returned."
        ),
    )
    def use_secret(entry: str, field: str, shell: str, ctx: Context[Any, Any]) -> str:
        hub, request, raw_token, _host, source_ip = _auth(ctx)
        if shell not in VALID_SHELLS:
            raise ToolError("VALIDATION_ERROR: shell must be 'bash' or 'powershell'")
        try:
            token, found = _fetchable_entry(hub, raw_token, entry, source_ip)
            _require_fields(found, [field])
            # "Ask me first": no link exists before the owner allows this use.
            require_approval(
                hub.vault,
                token=token,
                entry=found,
                tool="use_secret",
                params={"field": field, "shell": shell},
                summary=f"Field: {field}\nCommand for: {shell}",
                source_address=source_ip,
            )
            issued = hub.fetch_links.issue(
                entry_id=found.id,
                field_label=field,
                token_id=token.id,
                source_ip=source_ip,
            )
        except HubError as exc:
            raise _hub_error_as_tool_error(exc) from None

        link_url = _hub_url(request, hub, issued.path)
        try:
            entry_type = get_type(found.type)
            template = entry_type.command_templates.get(shell)
        except HubError:
            template = None
        if not template:
            template = "curl -fsS LINK" if shell == "bash" else "curl.exe -fsS LINK"
        command = template.replace("LINK", link_url)
        payload = {
            "entry": found.name,
            "field": field,
            "shell": shell,
            "command": command,
            "expires_at": issued.expires_at,
            "lifetime_seconds": issued.lifetime_seconds,
            "handling_rules": HANDLING_RULES,
        }
        return json.dumps(payload, sort_keys=True)

    @tool(
        name="run_with_secret",
        meta=_contract_meta("run_with_secret"),
        description=(
            "Run a program on this machine with secrets of a fetch-enabled active entry "
            "in its environment. Give your own command line as command, and the shell "
            "(bash, or powershell with curl.exe). env maps each variable name to a field "
            "label, for example {\"PGPASSWORD\": \"password\"}. Without env, every secret "
            "field is set under its label in upper case. Returns one ready-to-run line "
            "with a one-time link for each variable. Run that line as given. It stops "
            "without running your command if a value cannot be fetched. "
            "The secret value is not returned."
        ),
    )
    def run_with_secret(
        entry: str,
        command: str,
        shell: str,
        ctx: Context[Any, Any],
        env: dict[str, str] | None = None,
    ) -> str:
        hub, request, raw_token, _host, source_ip = _auth(ctx)
        if shell not in VALID_SHELLS:
            raise ToolError("VALIDATION_ERROR: shell must be 'bash' or 'powershell'")
        try:
            token, found = _fetchable_entry(hub, raw_token, entry, source_ip)
            # Everything is checked before the first link is made.
            fields_by_name = _env_for_run(found, env)
            check_env_names(list(fields_by_name), shell)
            _require_fields(found, fields_by_name.values())
            check_command(command)
            # "Ask me first": no link exists before the owner allows this exact run.
            require_approval(
                hub.vault,
                token=token,
                entry=found,
                tool="run_with_secret",
                params={"command": command, "shell": shell, "env": fields_by_name},
                summary=(
                    f"Command: {command}\n"
                    f"Fields: {', '.join(fields_by_name.values())}\n"
                    f"Command for: {shell}"
                ),
                source_address=source_ip,
            )
            issued = [
                hub.fetch_links.issue(
                    entry_id=found.id,
                    field_label=label,
                    token_id=token.id,
                    source_ip=source_ip,
                )
                for label in fields_by_name.values()
            ]
            line = build_line(
                shell,
                command,
                [
                    (name, _hub_url(request, hub, link.path))
                    for name, link in zip(fields_by_name, issued, strict=True)
                ],
            )
        except HubError as exc:
            raise _hub_error_as_tool_error(exc) from None
        payload = {
            "entry": found.name,
            "shell": shell,
            "command": line,
            "env_names": list(fields_by_name),
            "expires_at": min(link.expires_at for link in issued),
            "lifetime_seconds": min(link.lifetime_seconds for link in issued),
            "handling_rules": HANDLING_RULES,
        }
        return json.dumps(payload, sort_keys=True)

    @tool(
        name="call_api",
        description=(
            "Call the entry's stored base URL with the selected secret attached by the hub. "
            "The request goes only to the entry's base URL scheme and host, redirects are "
            "not followed, writes require allow_writes, and entry secrets are redacted "
            "from the response headers and body before returning. "
            "Send a JSON body by passing the object or array directly as body (or JSON "
            "text); it is sent as application/json unless you set Content-Type yourself. "
            "Example: body={\"name\": \"demo\"}."
        ),
    )
    async def call_api(
        entry: str,
        ctx: Context[Any, Any],
        field: CallApiField = _NO_CALL_API_FIELD,
        method: str = "GET",
        path: str = "/",
        query: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        body: Annotated[Any, WithJsonSchema(CALL_API_BODY_SCHEMA)] = None,
    ) -> str:
        hub, _request, raw_token, _host, source_ip = await AGENTS.run(_auth, ctx)
        if field == _INVALID_CALL_API_FIELD:
            raise ToolError("VALIDATION_ERROR: field must be text or null")
        field_value: str | None = field or None
        if body is not None and not isinstance(body, (str, dict, list)):
            raise ToolError(
                "VALIDATION_ERROR: body must be text, a JSON object or a JSON array"
            )
        try:
            token = await AGENTS.run(hub.vault.verify_token, raw_token)
            result = await hub.api_call.call_api(
                entry,
                field=field_value,
                method=method,
                path=path,
                query=query,
                headers=headers,
                body=body,
                token=token,
                source_address=source_ip,
            )
        except HubError as exc:
            raise _hub_error_as_tool_error(exc) from None
        return json.dumps(result, sort_keys=True)

    @tool(
        name="ssh_run",
        description=(
            "Connect to the entry's stored SSH host with the hub-held key and run one "
            "command. Host keys must match the pinned key; sudo requires allow_sudo; "
            "output is capped and entry secrets are redacted before returning. "
            "sudo works only with a passwordless sudo rule on the server. The hub "
            "sends no sudo password."
        ),
    )
    async def ssh_run(
        entry: str,
        command: str,
        ctx: Context[Any, Any],
        sudo: bool = False,
        timeout_seconds: float | None = None,
    ) -> str:
        hub, _request, raw_token, _host, source_ip = await AGENTS.run(_auth, ctx)
        try:
            token = await AGENTS.run(hub.vault.verify_token, raw_token)
            result = await hub.ssh_ops.ssh_run(
                entry,
                command,
                sudo=sudo,
                timeout_seconds=timeout_seconds,
                token=token,
                source_address=source_ip,
            )
        except HubError as exc:
            raise _hub_error_as_tool_error(exc) from None
        return json.dumps(result, sort_keys=True)

    # ---- scoped maintenance tools (default-off owner grants) ----

    @tool(
        name="create_entry",
        meta=_contract_meta("create_entry"),
        description=(
            "Create a new active typed entry. Requires the token's create_entry grant "
            "(off by default). No secret value is accepted in this call: the hub returns "
            "a short-lived single-use write-only HTTPS deposit URL; POST the field "
            "values there as JSON (fields: [{label, value} or value_base64]) to complete "
            "creation. Only one entry is created; the deposit is consumed once. "
            "Returns the deposit URL, expiry and the field labels expected."
        ),
    )
    def create_entry(
        entry_type: str,
        metadata: dict[str, Any],
        ctx: Context[Any, Any],
        fields: list[Any] | None = None,
    ) -> str:
        hub, request, raw_token, _host, source_ip = _auth(ctx)
        try:
            token = hub.vault.verify_token(raw_token)
            supplied_labels = _field_labels_from_arguments(fields)
            issued = hub.maintenance.issue_deposit(
                token=token,
                action="create_entry",
                source_ip=source_ip,
                entry_type=entry_type,
                fields=supplied_labels,
                metadata=_metadata_from_arguments(metadata),
            )
        except HubError as exc:
            raise _hub_error_as_tool_error(exc) from None
        deposit_specs = [
            {"label": spec.get("label"), "kind": spec.get("kind")}
            for spec in (supplied_labels or [])
        ]
        payload = {
            "deposit_url": _deposit_url(request, hub, issued.path),
            "deposit_expires_at": issued.expires_at,
            "deposit_lifetime_seconds": issued.lifetime_seconds,
            "single_use": True,
            "entry_type": entry_type,
            "fields": deposit_specs,
            "how_to_complete": (
                "POST JSON with a fields list of {label, value} or {label, value_base64} "
                "to deposit_url once. Include every required field of the type. The hub "
                "returns identifiers and revision, never a secret."
            ),
            "handling_note": (
                "Paste/upload secret values into the deposit request body only; never "
                "put them in MCP arguments, chat messages or logs."
            ),
        }
        return json.dumps(payload, sort_keys=True)

    @tool(
        name="update_entry_metadata",
        meta=_contract_meta("update_entry_metadata"),
        description=(
            "Edit only the allowlisted metadata of an active entry: aliases, "
            "description, usage_notes and the informational ip_address. Requires the "
            "token's update_entry_metadata grant (off by default) and the entry's "
            "current expected_revision. Routing fields, pins, modes, allowed tokens, "
            "state and secrets cannot be changed; owner-only entries are refused."
        ),
    )
    def update_entry_metadata(
        entry: str,
        metadata: dict[str, Any],
        expected_revision: int,
        ctx: Context[Any, Any],
    ) -> str:
        hub, _request, raw_token, _host, source_ip = _auth(ctx)
        try:
            token = hub.vault.verify_token(raw_token)
            updated = hub.maintenance.update_entry_metadata(
                token=token,
                entry_ref=entry,
                patch=metadata,
                expected_revision=expected_revision,
                source_ip=source_ip,
            )
        except HubError as exc:
            raise _hub_error_as_tool_error(exc) from None
        payload = {
            "id": updated.id,
            "name": updated.name,
            "aliases": list(updated.aliases),
            "description": updated.description,
            "usage_notes": updated.usage_notes,
            "ip_address": entry_ip_address(updated),
            "revision": updated.revision,
            "updated_at": updated.updated_at,
        }
        return json.dumps(payload, sort_keys=True)

    @tool(
        name="rotate_secret",
        meta=_contract_meta("rotate_secret"),
        description=(
            "Start replacing the value of one secret field of an active entry. Requires "
            "the token's rotate_secret grant (off by default). No secret value is "
            "accepted in this call: the hub returns a short-lived single-use write-only "
            "HTTPS deposit URL bound to the token, source address, field and "
            "expected_revision; POST a JSON value body (value or value_base64) there once. "
            "The previous value stays in owner-only version history."
        ),
    )
    def rotate_secret(
        entry: str,
        field: str,
        expected_revision: int,
        ctx: Context[Any, Any],
    ) -> str:
        hub, request, raw_token, _host, source_ip = _auth(ctx)
        try:
            token = hub.vault.verify_token(raw_token)
            issued = hub.maintenance.issue_deposit(
                token=token,
                action="rotate_secret",
                source_ip=source_ip,
                entry_ref=entry,
                target_field=field,
                expected_revision=expected_revision,
            )
        except HubError as exc:
            raise _hub_error_as_tool_error(exc) from None
        payload = {
            "deposit_url": _deposit_url(request, hub, issued.path),
            "deposit_expires_at": issued.expires_at,
            "deposit_lifetime_seconds": issued.lifetime_seconds,
            "single_use": True,
            "entry": entry,
            "field": field,
            "expected_revision": expected_revision,
            "how_to_complete": (
                "POST JSON with value or value_base64 to deposit_url "
                "once. The hub returns identifiers and the new revision, never a value."
            ),
            "handling_note": (
                "Send the new value in the deposit request body only; never put it in "
                "MCP arguments, chat messages or logs."
            ),
        }
        return json.dumps(payload, sort_keys=True)

    @tool(
        name="request_retirement",
        meta=_contract_meta("request_retirement"),
        description=(
            "Ask the owner to retire an active entry. Requires the token's "
            "request_retirement grant (off by default). Creates a pending request; the "
            "entry stays active until the owner approves it. An optional short reason "
            "is recorded for the owner. Owner-only entries are refused."
        ),
    )
    def request_retirement(
        entry: str,
        ctx: Context[Any, Any],
        reason: str | None = None,
    ) -> str:
        hub, _request, raw_token, _host, source_ip = _auth(ctx)
        try:
            token = hub.vault.verify_token(raw_token)
            request_obj = hub.maintenance.request_retirement(
                token=token,
                entry_ref=entry,
                reason=reason,
                source_ip=source_ip,
            )
        except HubError as exc:
            raise _hub_error_as_tool_error(exc) from None
        payload = {
            "request_id": request_obj.id,
            "entry_id": request_obj.entry_id,
            "entry_name": request_obj.entry_name,
            "status": request_obj.status,
            "created_at": request_obj.created_at,
            "owner_decision_required": True,
        }
        return json.dumps(payload, sort_keys=True)

    return server


# The library reads the instructions from one shared attribute, at a later moment than the
# token check. A value for each request keeps the owner text away from other callers.
_INSTRUCTIONS: ContextVar[str] = ContextVar("instructions", default=DEFAULT_SERVER_INSTRUCTIONS)


def _give_each_request_its_instructions(server: MCPServer) -> None:
    lowlevel = server._lowlevel_server
    shared = type(lowlevel)
    # A property of a class wins over the attribute of the object.
    read = property(lambda _: _INSTRUCTIONS.get(), lambda _, value: None)
    lowlevel.__class__ = type(shared.__name__, (shared,), {"instructions": read})


class MCPAuthMiddleware:
    """ASGI wrapper that enforces static bearer auth and refreshes instructions."""

    def __init__(
        self,
        app: ASGIApp,
        hub_getter: Callable[[], HubState],
    ):
        self._app = app
        self._hub_getter = hub_getter

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self._app(scope, receive, send)
            return
        headers = Headers(scope=scope)
        hub = self._hub_getter()
        raw_token = None
        if not insecure_mcp_enabled():
            raw_token = _bearer_token(headers.get("authorization"))
            if raw_token is None:
                await self._unauthorized(
                    scope,
                    receive,
                    send,
                    "Authentication required: send Authorization: Bearer <token>",
                    {"WWW-Authenticate": "Bearer"},
                )
                return
        try:
            instructions = await AGENTS.run(
                self._instructions_for, hub, raw_token, _client_ip(Request(scope))
            )
        except HubError as exc:
            # No WWW-Authenticate here, although RFC 9110 asks for it. With any value of it,
            # Codex hides the message and tells the user to log in, which is impossible.
            await self._unauthorized(scope, receive, send, exc.message, {})
            return
        _INSTRUCTIONS.set(instructions)
        state = scope.setdefault("state", {})
        state["gph_hub"] = hub
        await self._app(scope, receive, send)

    @staticmethod
    def _instructions_for(hub: HubState, raw_token: str | None, source_ip: str | None) -> str:
        """Check the token, if one is needed, and read the owner text for its holder."""
        with contextlib.suppress(HubLockedError, DatabaseBusyError, VaultDiskError):
            if raw_token is not None:
                hub.vault.verify_token(raw_token, source_address=source_ip)
            return hub.settings.get_server_instructions()
        # A token that was not checked gets no owner text. Every tool call checks it
        # again and answers with the clear error.
        return DEFAULT_SERVER_INSTRUCTIONS

    async def _unauthorized(
        self, scope: Scope, receive: Receive, send: Send, message: str, headers: dict[str, str]
    ) -> None:
        response = JSONResponse(
            status_code=401,
            content={"error": {"code": "TOKEN_INVALID", "message": message}},
            headers={"Cache-Control": "no-store", **headers},
        )
        await response(scope, receive, send)


def build_mcp_mount(
    hub_getter: Callable[[], HubState],
) -> tuple[ASGIApp, MCPServer, StreamableHTTPSessionManager]:
    """Create the MCP server, its wrapped ASGI app and its session manager."""
    server = create_mcp_server()
    _give_each_request_its_instructions(server)
    inner = server.streamable_http_app(
        streamable_http_path="/mcp",
        json_response=True,
        stateless_http=False,
        host="0.0.0.0",
        transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
    )
    manager = server.session_manager
    wrapped = MCPAuthMiddleware(cast(ASGIApp, inner), hub_getter)
    return wrapped, server, manager
