"""Host-pinned HTTPX call engine for hub-side API operations.

The engine sends a request only to the scheme and host of the entry's stored base
URL, never follows redirects, enforces the per-entry write switch, refuses agent
header/query overrides of the credential or Host, redacts entry secrets from the
response, and caps the response body with a clear truncation marker.
"""

from __future__ import annotations

import asyncio
import base64
import json
from typing import Any
from urllib.parse import quote, quote_plus, urlencode, urlsplit

import httpx

from .approvals import require_approval
from .errors import (
    HeaderOverrideRefusedError,
    HostMismatchError,
    HubError,
    OperationFailedError,
    OperationTimeoutError,
    RedirectRefusedError,
    ValidationError,
    WritesNotAllowedError,
    logger,
    type_and_place,
)
from .models import AgentToken, Entry
from .operations import (
    RemoteAction,
    all_secret_strings,
    check_still_allowed,
    check_token_access,
    load_entry_for_operation,
    pick_secret_field,
    plain_value,
    redact_headers,
    redacted_output,
)
from .settings import DEFAULT_LIMITS, SettingsService
from .vault import Vault
from .workers import AGENTS, OWNER, Workers

DEFAULT_CALL_API_TIMEOUT_SECONDS = DEFAULT_LIMITS["call_api_timeout_seconds"]
DEFAULT_CALL_API_BODY_LIMIT_BYTES = DEFAULT_LIMITS["call_api_body_limit_bytes"]
TRUNCATION_MARKER = "\n[response truncated]"

_FILTERED_RESPONSE_HEADERS = {
    "set-cookie",
    "set-cookie2",
    "www-authenticate",
    "proxy-authenticate",
    "transfer-encoding",
    "connection",
    "keep-alive",
    "upgrade",
}


def _base_url(entry: Entry) -> tuple[str, str, int | None, str]:
    raw = plain_value(entry, "base_url")
    if not raw:
        raise ValidationError("Entry has no base_url field")
    parts = urlsplit(raw.strip())
    if parts.scheme.lower() not in {"http", "https"}:
        raise ValidationError("Base URL must use http or https")
    if not parts.hostname:
        raise ValidationError("Base URL must include a host")
    if parts.username or parts.password:
        raise ValidationError("Base URL must not embed credentials")
    host = parts.hostname.lower()
    port = parts.port
    prefix = parts.path.rstrip("/")
    return parts.scheme.lower(), host, port, prefix


def _effective_port(port: int | None, scheme: str) -> int:
    if port is not None:
        return port
    return 443 if scheme == "https" else 80


# How much of a request body the owner sees before allowing an "Ask me first" call.
_BODY_SHOWN = 1500


def _body_for_owner(sent_body: bytes) -> str:
    """The size and the start of the body, as text. The approval itself covers every byte."""
    if not sent_body:
        return "No body"
    text = sent_body.decode("utf-8", errors="replace")
    shown = text[:_BODY_SHOWN] + (" [cut]" if len(text) > _BODY_SHOWN else "")
    return f"Body ({len(sent_body)} bytes):\n{shown}"


class ApiCallEngine:
    """Entry-scoped hub-side HTTP caller. Public methods are safe to wire from MCP."""

    def __init__(self, vault: Vault, settings: SettingsService | None = None):
        self._vault = vault
        self._settings = settings or SettingsService(vault)

    def _timeout_seconds(self) -> float:
        limits = self._settings.get_limits()
        value = limits.get("call_api_timeout_seconds", DEFAULT_CALL_API_TIMEOUT_SECONDS)
        return float(value) if value and value > 0 else float(DEFAULT_CALL_API_TIMEOUT_SECONDS)

    def _body_limit(self) -> int:
        limits = self._settings.get_limits()
        value = limits.get("call_api_body_limit_bytes", DEFAULT_CALL_API_BODY_LIMIT_BYTES)
        return int(value) if value and value > 0 else DEFAULT_CALL_API_BODY_LIMIT_BYTES

    async def call_api(
        self,
        entry_ref: str,
        *,
        field: str | None = None,
        method: str = "GET",
        path: str = "/",
        query: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        body: str | bytes | dict[str, Any] | list[Any] | None = None,
        token: AgentToken | None = None,
        source_address: str | None = None,
        client: httpx.AsyncClient | None = None,
    ) -> dict[str, Any]:
        """Call the entry's base URL with the selected secret attached.

        Returns ``{"status", "headers", "body", "truncated"}``. Raises ``HubError``
        subclasses with stable codes and records activity metadata only.
        """
        entry: Entry | None = None
        field_label: str | None = None
        action = RemoteAction()
        workers = AGENTS if token is not None else OWNER

        def prepare() -> tuple[Entry, str, float, int]:
            nonlocal entry, field_label  # a failure is recorded with what is known
            entry = load_entry_for_operation(self._vault, entry_ref, token=token)
            check_token_access(self._vault, token, entry)
            field_label = pick_secret_field(entry, field).label
            return entry, field_label, self._timeout_seconds(), self._body_limit()

        try:
            found, label, timeout, limit = await workers.finish(prepare)
            result = await self._execute(
                found,
                label,
                method=method,
                path=path,
                query=query,
                headers=headers,
                body=body,
                client=client,
                action=action,
                timeout=timeout,
                limit=limit,
                token=token,
                workers=workers,
                source_address=source_address,
            )
        except asyncio.CancelledError:
            with action.recording_cancelled():
                await workers.finish(
                    self._record_use, entry, field_label, token, source_address, "error"
                )
            raise
        except HubError as exc:
            outcome = "denied" if exc.code in {
                "WRITES_NOT_ALLOWED",
                "HEADER_OVERRIDE_REFUSED",
                "HUB_MODE_NOT_ALLOWED",
                "APPROVAL_REQUIRED",
                "APPROVAL_REFUSED",
                "APPROVAL_LIMIT",
            } else "error"
            with action.recording():
                await workers.finish(
                    self._record, entry, field_label, token, source_address, outcome
                )
            raise
        except Exception as exc:
            logger.error("Unexpected error in call_api: %s", type_and_place(exc))
            with action.recording():
                await workers.finish(
                    self._record, entry, field_label, token, source_address, "error"
                )
            raise OperationFailedError("API call failed") from exc
        with action.recording():
            await workers.finish(
                self._record_use, entry, field_label, token, source_address, "ok"
            )
        return result

    def _record_use(
        self,
        entry: Entry | None,
        field_label: str | None,
        token: AgentToken | None,
        source_address: str | None,
        outcome: str,
    ) -> None:
        with self._vault.change():
            self._record(entry, field_label, token, source_address, outcome)
            if entry is None:
                return
            if token:
                self._vault._get_tokens().record_use(token.id, entry_id=entry.id)
            self._vault._get_entries().mark_used(
                entry.id, token_id=token.id if token else None
            )

    def _record(
        self,
        entry: Entry | None,
        field_label: str | None,
        token: AgentToken | None,
        source_address: str | None,
        outcome: str,
    ) -> None:
        self._vault._get_activity().record(
            "call_api",
            outcome,
            token_id=token.id if token else None,
            token_name=token.name if token else None,
            entry_id=entry.id if entry else None,
            entry_name=entry.name if entry else None,
            field=field_label,
            source_address=source_address,
        )

    async def _execute(
        self,
        entry: Entry,
        field_label: str,
        *,
        method: str,
        path: str,
        query: dict[str, Any] | None,
        headers: dict[str, str] | None,
        body: str | bytes | dict[str, Any] | list[Any] | None,
        client: httpx.AsyncClient | None,
        action: RemoteAction,
        timeout: float,
        limit: int,
        token: AgentToken | None,
        workers: Workers,
        source_address: str | None = None,
    ) -> dict[str, Any]:
        if body is not None and not isinstance(body, (str, bytes, dict, list)):
            raise ValidationError("Body must be text, a JSON object or a JSON array")
        scheme, host, port, prefix = _base_url(entry)
        method_upper = (method or "GET").strip().upper()
        if not method_upper.isalpha():
            raise ValidationError("Invalid HTTP method")
        allow_writes = self._bool_field(entry, "allow_writes", default=False)
        if not allow_writes and method_upper not in {"GET", "HEAD"}:
            raise WritesNotAllowedError("Writes are not allowed for this entry")

        secret_obj = pick_secret_field(entry, field_label)
        secret_raw = secret_obj.value
        if secret_raw is None:
            raise ValidationError("Selected field has no value")
        secret = (
            secret_raw.decode("utf-8", errors="replace")
            if isinstance(secret_raw, bytes)
            else secret_raw
        )

        credential_header, credential_value, credential_query_name, credential_query_value = (
            self._attachment(entry, secret)
        )

        request_headers: dict[str, str] = {}
        lowered_seen: dict[str, str] = {}
        for name, value in (headers or {}).items():
            if not isinstance(name, str) or not isinstance(value, str):
                raise ValidationError("Headers must be a map of text to text")
            clean = name.strip()
            lowered = clean.lower()
            if lowered in lowered_seen:
                raise HeaderOverrideRefusedError("Duplicate header is not allowed")
            if lowered == "host":
                raise HeaderOverrideRefusedError("Host header cannot be set by the caller")
            if credential_header and lowered == credential_header.lower():
                raise HeaderOverrideRefusedError(
                    "Caller cannot override the credential header"
                )
            lowered_seen[lowered] = value
            request_headers[clean] = value
        if isinstance(body, (dict, list)):
            request_body: str | bytes | None = json.dumps(body)
            if "content-type" not in lowered_seen:
                request_headers["Content-Type"] = "application/json"
        else:
            request_body = body
        if credential_header:
            request_headers[credential_header] = credential_value

        params: dict[str, str] = {}
        for key, value in (query or {}).items():
            if not isinstance(key, str):
                raise ValidationError("Query keys must be text")
            if credential_query_name and key.lower() == credential_query_name.lower():
                raise HeaderOverrideRefusedError(
                    "Caller cannot override the credential query parameter"
                )
            if isinstance(value, (list, tuple)):
                if not all(isinstance(v, str) for v in value):
                    raise ValidationError("Query values must be text")
                params[key] = ",".join(str(v) for v in value)
            elif isinstance(value, (str, int, float)) and not isinstance(value, bool):
                params[key] = str(value)
            else:
                raise ValidationError("Query values must be text")
        if credential_query_name:
            params[credential_query_name] = credential_query_value

        raw_path = path if path is not None else "/"
        if not isinstance(raw_path, str):
            raise ValidationError("Path must be text")
        path_parts = urlsplit(raw_path)
        if path_parts.scheme or path_parts.netloc:
            raise HostMismatchError("Request path must be relative to the entry base URL")
        if raw_path.startswith("//") or "\\" in raw_path:
            raise HostMismatchError("Request path must be relative to the entry base URL")
        if path_parts.query:
            # Disallow embedding query in the path so the override check cannot be bypassed.
            raise ValidationError("Pass query parameters via the query argument")
        clean_path = path_parts.path or "/"
        joined = f"{prefix}/{clean_path.lstrip('/')}" if prefix else f"/{clean_path.lstrip('/')}"
        host_for_url = f"[{host}]" if ":" in host else host
        default_port = 443 if scheme == "https" else 80
        port_part = f":{port}" if port is not None and port != default_port else ""
        url = httpx.URL(f"{scheme}://{host_for_url}{port_part}{joined}", params=params or None)

        target = urlsplit(str(url))
        target_origin = (
            target.scheme.lower(),
            (target.hostname or "").lower(),
            _effective_port(target.port, scheme),
        )
        if target_origin != (scheme, host, _effective_port(port, scheme)):
            raise HostMismatchError("Request target does not match the entry host")

        secrets = all_secret_strings(entry)
        redaction_values = list(secrets)
        redaction_values.append(secret)
        if credential_value:
            redaction_values.append(credential_value)
            if " " in credential_value:
                redaction_values.append(credential_value.split(" ", 1)[1])
        if credential_header and credential_header.lower() == "authorization" and (
            credential_value.lower().startswith("basic ")
        ):
            username = plain_value(entry, "username") or ""
            redaction_values.append(f"{username}:{secret}")
        for candidate in (secret, credential_query_value):
            if candidate:
                redaction_values.append(quote(candidate, safe=""))
                redaction_values.append(quote_plus(candidate))
        secrets = [value for value in redaction_values if value]

        # "Ask me first": after every check of the request, before anything is sent.
        if token is not None:
            asked_query = {
                key: value
                for key, value in params.items()
                if not credential_query_name or key != credential_query_name
            }
            sent_body = request_body.encode("utf-8") if isinstance(request_body, str) else (
                request_body or b""
            )
            await workers.finish(
                require_approval,
                self._vault,
                token=token,
                entry=entry,
                tool="call_api",
                params={
                    "field": field_label,
                    "method": method_upper,
                    "path": raw_path,
                    "query": query or {},
                    "headers": headers or {},
                    "body": body,
                },
                summary="\n".join(
                    [
                        f"{method_upper} {clean_path}"
                        + (f"?{urlencode(asked_query)}" if asked_query else ""),
                        *(
                            ["Headers: " + ", ".join(sorted(headers))]
                            if headers
                            else []
                        ),
                        _body_for_owner(sent_body),
                    ]
                ),
                source_address=source_address,
            )

        own_client = client is None
        if client is None:
            client = httpx.AsyncClient(
                follow_redirects=False,
                timeout=httpx.Timeout(timeout),
                trust_env=False,
            )
        try:
            assert client is not None
            await workers.finish(check_still_allowed, self._vault, token)
            try:
                action.sent = True
                async with client.stream(
                    method_upper,
                    url,
                    headers=request_headers,
                    content=request_body,
                    timeout=httpx.Timeout(timeout),
                    follow_redirects=False,
                ) as response:
                    action.finished = True
                    if 300 <= response.status_code < 400:
                        raise RedirectRefusedError("Redirects are not followed")
                    filtered: dict[str, str] = {}
                    for name, value in response.headers.items():
                        if name.lower() in _FILTERED_RESPONSE_HEADERS:
                            continue
                        filtered[name] = value
                    filtered = redact_headers(filtered, secrets)
                    chunks: list[bytes] = []
                    total = 0
                    # Retain bounded lookahead so a secret spanning the output
                    # cap is recognized even when split across HTTP chunks.
                    read_limit = limit + max(
                        (len(secret.encode("utf-8")) for secret in secrets), default=1,
                    )
                    if method_upper != "HEAD":
                        async for chunk in response.aiter_bytes():
                            remaining = read_limit - total
                            if remaining <= 0:
                                break
                            if len(chunk) > remaining:
                                chunks.append(chunk[:remaining])
                                total += remaining
                                break
                            chunks.append(chunk)
                            total += len(chunk)
                            if total >= read_limit:
                                break
                    raw_body = b"".join(chunks)
                    text, truncated = redacted_output(raw_body, secrets, limit)
                    if truncated:
                        text = text + TRUNCATION_MARKER
                    return {
                        "status": int(response.status_code),
                        "headers": filtered,
                        "body": text,
                        "truncated": truncated,
                    }
            except HubError:
                raise
            except httpx.TimeoutException as exc:
                if isinstance(exc, httpx.ConnectTimeout):
                    action.sent = False
                raise OperationTimeoutError("API call timed out") from exc
            except httpx.HTTPError as exc:
                if isinstance(exc, httpx.ConnectError):
                    action.sent = False
                raise OperationFailedError("API call failed") from exc
        finally:
            if own_client:
                await client.aclose()

    @staticmethod
    def _bool_field(entry: Entry, label: str, *, default: bool) -> bool:
        from .operations import bool_value

        return bool_value(entry, label, default=default)

    @staticmethod
    def _attachment(entry: Entry, secret: str) -> tuple[str | None, str, str | None, str]:
        mode = (plain_value(entry, "attach_mode") or "bearer").strip().lower()
        if mode == "bearer":
            return "Authorization", f"Bearer {secret}", None, ""
        if mode == "basic":
            username = plain_value(entry, "username") or ""
            encoded = base64.b64encode(f"{username}:{secret}".encode()).decode("ascii")
            return "Authorization", f"Basic {encoded}", None, ""
        if mode == "header":
            header_name = plain_value(entry, "header_name") or plain_value(
                entry, "custom_header_name"
            )
            if not header_name or not header_name.strip():
                raise ValidationError("Entry is missing the custom header name")
            prefix = plain_value(entry, "header_prefix") or ""
            return header_name.strip(), f"{prefix}{secret}", None, ""
        if mode == "query":
            param = plain_value(entry, "query_param_name") or "api_key"
            if not param.strip():
                raise ValidationError("Entry is missing the query parameter name")
            return None, "", param.strip(), secret
        raise ValidationError("Unknown attach_mode for entry")
