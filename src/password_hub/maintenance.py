"""Scoped MCP entry maintenance writes.

This module is the only write path for the four maintenance scopes:

* ``create_entry``: create a new active entry from validated metadata plus secret
  values placed in a write-only deposit. No secret value ever crosses the MCP
  argument channel or appears in a tool result, hub log, error or activity row.
* ``update_entry_metadata``: change only ``aliases``, ``description``,
  ``usage_notes`` and the informational ``ip_address`` entry attribute. Routing
  fields (``base_url``, ``host``, ``account``, ``machine``, ``attach_mode`` ...),
  pin fields, modes, allowed tokens, state, field values and revisions cannot be
  changed by an agent.
* ``rotate_secret``: replace the active value of one existing secret field using
  a write-only deposit. The previous value is kept in the last-10 version history.
  The agent cannot read any version, old or new.
* ``request_retirement``: create a pending request that the owner approves or
  rejects. The entry stays active until the owner approves.

All writes run inside one database transaction that re-checks the grant, token
state, deposit state (when a deposit is used), entry existence/state and revision,
so a revocation, expiry, replay or stale edit cannot commit. Success audit rows are
written in the same transaction; denial audit rows are written on their own only
after the rejected transaction has rolled back.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import secrets
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from .activity import ActivityLog
from .db import Database
from .discovery import IP_ADDRESS_FIELD
from .entries import (
    OWNER_ONLY_TYPES,
    default_modes_for_type,
    read_revision_conflict,
    revision_conflict,
    validate_value,
)
from .errors import (
    ConflictError,
    DepositGoneError,
    DuplicateNameError,
    HubError,
    NotFoundError,
    TokenError,
    ValidationError,
)
from .grants import (
    SCOPE_CREATE_ENTRY,
    SCOPE_REQUEST_RETIREMENT,
    SCOPE_ROTATE_SECRET,
    SCOPE_UPDATE_ENTRY_METADATA,
    GrantDeniedError,
)
from .models import AgentToken, Entry, RetirementRequest
from .tokens import AccessDecision, decision_from_rows
from .types import get_type, type_names
from .vault import Vault

DEPOSIT_TOKEN_BYTES = 32
DEFAULT_DEPOSIT_TTL_SECONDS = 120
MIN_DEPOSIT_TTL_SECONDS = 15
MAX_DEPOSIT_TTL_SECONDS = 300
MAX_METADATA_TEXT = 4000
MAX_ALIAS_COUNT = 64
MAX_REASON_LENGTH = 1000
MAX_FIELDS_PER_ENTRY = 100
MAX_VERSIONS = 10

ALLOWED_METADATA_KEYS = frozenset({"aliases", "description", "usage_notes", "ip_address"})

# Plain fields that decide where a credential is sent or what the hub may do with
# it. They require a direct ``create_entry`` grant and are refused on an entry an
# agent did not itself create (attaching a new destination to an existing secret).
PROTECTED_PLAIN_FIELDS = frozenset(
    {
        "base_url",
        "attach_mode",
        "header_name",
        "header_prefix",
        "query_param_name",
        "custom_header_name",
        "allow_writes",
        "allow_sudo",
        "host",
        "port",
        "username",
        "url",
        "machine",
        "database",
        "account",
        "path",
        "scheme",
    }
)

VALID_ENVIRONMENTS = frozenset({"production", "sandbox", "test", "lab"})
_BYTES_TAG = "__gph_bytes_b64__"


class ProtectedEntryError(HubError):
    code = "PROTECTED_ENTRY"


class DepositExpiredOrUsedError(HubError):
    code = "DEPOSIT_GONE"


class RequestExistsError(HubError):
    code = "REQUEST_EXISTS"


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _iso(dt: datetime) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC).isoformat()


def _parse_iso(value: str) -> datetime:
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _hash_ticket(ticket: str) -> str:
    return hashlib.sha256(ticket.encode("utf-8")).hexdigest()


def validate_ip_address(value: Any) -> str:
    import ipaddress

    if not isinstance(value, str):
        raise ValidationError("ip_address must be text")
    cleaned = value.strip()
    if not cleaned:
        raise ValidationError("ip_address must not be empty")
    if len(cleaned) > 64 or any(ch.isspace() for ch in cleaned):
        raise ValidationError("ip_address is not a valid IPv4 or IPv6 address")
    try:
        ipaddress.ip_address(cleaned)
    except ValueError:
        raise ValidationError("ip_address is not a valid IPv4 or IPv6 address") from None
    return cleaned


def _validate_text(value: Any, label: str, *, max_length: int) -> str:
    if not isinstance(value, str):
        raise ValidationError(f"{label} must be text")
    if "\x00" in value:
        raise ValidationError(f"{label} must not contain NUL characters")
    if len(value) > max_length:
        raise ValidationError(f"{label} exceeds {max_length} characters")
    return value


def validate_aliases(value: Any) -> list[str]:
    if not isinstance(value, list):
        raise ValidationError("aliases must be a list of strings")
    if len(value) > MAX_ALIAS_COUNT:
        raise ValidationError(f"aliases may contain at most {MAX_ALIAS_COUNT} items")
    cleaned: list[str] = []
    seen: set[str] = set()
    for item in value:
        if not isinstance(item, str):
            raise ValidationError("aliases must contain only strings")
        alias = item.strip()
        if not alias:
            continue
        if len(alias) > 200 or any(ch in alias for ch in ("\r", "\n", "\x00")):
            raise ValidationError("Each alias must be a single short line")
        key = alias.casefold()
        if key not in seen:
            seen.add(key)
            cleaned.append(alias)
    return cleaned


def validate_metadata_patch(patch: Any) -> dict[str, Any]:
    """Validate an agent metadata patch against the strict allowlist."""
    if not isinstance(patch, dict):
        raise ValidationError("metadata must be an object")
    unknown = set(patch.keys()) - ALLOWED_METADATA_KEYS
    if unknown:
        raise ValidationError(
            "Only aliases, description, usage_notes and ip_address may be changed by "
            f"an agent; refused: {sorted(unknown)}"
        )
    if not patch:
        raise ValidationError("At least one metadata field must be supplied")
    cleaned: dict[str, Any] = {}
    if "aliases" in patch:
        cleaned["aliases"] = validate_aliases(patch["aliases"])
    if "description" in patch:
        cleaned["description"] = _validate_text(
            patch["description"], "description", max_length=MAX_METADATA_TEXT
        )
    if "usage_notes" in patch:
        cleaned["usage_notes"] = _validate_text(
            patch["usage_notes"], "usage_notes", max_length=MAX_METADATA_TEXT
        )
    if "ip_address" in patch:
        cleaned["ip_address"] = validate_ip_address(patch["ip_address"])
    return cleaned


def validate_reason(value: Any) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        raise ValidationError("reason must be text")
    if "\x00" in value:
        raise ValidationError("reason must not contain NUL characters")
    if len(value) > MAX_REASON_LENGTH:
        raise ValidationError(f"reason exceeds {MAX_REASON_LENGTH} characters")
    return value.strip()


def validate_entry_metadata_for_agent(metadata: Any, *, entry_type: str) -> dict[str, Any]:
    """Validate the metadata an agent supplies when creating an entry.

    Only metadata keys are accepted; anything that would alter routing, pins,
    modes, access lists, state or revisions is refused.
    """
    if metadata is None:
        metadata = {}
    if not isinstance(metadata, dict):
        raise ValidationError("metadata must be an object")
    allowed_keys = {"name", "aliases", "description", "usage_notes", "environment"}
    unknown = set(metadata.keys()) - allowed_keys
    if unknown:
        raise ValidationError(
            "Only name, aliases, description, usage_notes and environment may be set by "
            f"an agent; refused: {sorted(unknown)}"
        )
    if not isinstance(entry_type, str) or not entry_type.strip():
        raise ValidationError("entry_type is required")
    get_type(entry_type)  # raises UNKNOWN_TYPE before anything else
    if entry_type in OWNER_ONLY_TYPES or default_modes_for_type(entry_type) == {"owner_only"}:
        raise ProtectedEntryError(
            f"{entry_type} entries are owner_only and cannot be created by an agent"
        )
    name = metadata.get("name")
    if not isinstance(name, str) or not name.strip():
        raise ValidationError("name is required for a created entry")
    name = name.strip()
    if len(name) > 200 or any(ch in name for ch in ("\r", "\n", "\x00")):
        raise ValidationError("name must be a single short line")
    cleaned: dict[str, Any] = {
        "name": name,
        "aliases": validate_aliases(metadata.get("aliases", [])),
        "description": _validate_text(
            metadata.get("description", ""), "description", max_length=MAX_METADATA_TEXT
        ),
        "usage_notes": _validate_text(
            metadata.get("usage_notes", ""), "usage_notes", max_length=MAX_METADATA_TEXT
        ),
        "environment": metadata.get("environment"),
    }
    if cleaned["environment"] is not None and cleaned["environment"] not in VALID_ENVIRONMENTS:
        raise ValidationError("Unknown environment")
    return cleaned


def validate_deposit_fields(
    fields: Any, *, entry_type: str, allow_protected: bool = False
) -> list[dict[str, Any]]:
    """Validate the field payload stored in a deposit before a ticket is issued.

    Secret values are validated for size only; no secret content is ever echoed.
    """
    if not isinstance(fields, list) or not fields:
        raise ValidationError("fields must be a non-empty list")
    if len(fields) > MAX_FIELDS_PER_ENTRY:
        raise ValidationError(f"At most {MAX_FIELDS_PER_ENTRY} fields are allowed")
    spec = get_type(entry_type)
    spec_kinds = {fs.label: fs.kind for fs in spec.fields}
    prepared: list[dict[str, Any]] = []
    seen: set[str] = set()
    for index, raw in enumerate(fields):
        where = _field_ref(index, raw)
        if not isinstance(raw, dict):
            raise ValidationError("Each field must be an object")
        allowed_field_keys = {"label", "kind", "value", "description"}
        extra = set(raw.keys()) - allowed_field_keys
        if extra:
            raise ValidationError("Deposited field has unsupported keys")
        label = raw.get("label")
        if not isinstance(label, str) or not label.strip():
            raise ValidationError("Field label is required")
        label = label.strip()
        if label in seen:
            raise ValidationError(f"Duplicate field label at {where}")
        seen.add(label)
        kind = raw.get("kind")
        if kind is None:
            kind = spec_kinds.get(label)
        if kind not in {"secret", "plain"}:
            raise ValidationError(f"{where} needs a kind of secret or plain")
        if kind == "plain" and not allow_protected and label in PROTECTED_PLAIN_FIELDS:
            raise ValidationError(
                f"{where} is a protected routing/mode field and cannot be supplied by an agent"
            )
        if (
            kind == "secret"
            and label in PROTECTED_PLAIN_FIELDS
            and spec_kinds.get(label) == "plain"
        ):
            raise ValidationError(f"{where} must be a plain field of this type")
        value = raw.get("value")
        if value is not None:
            if kind == "plain" and not isinstance(value, str):
                raise ValidationError(f"{where} is a plain field and must be text")
            try:
                validate_value(value)
            except ValidationError:
                raise ValidationError(f"{where} exceeds the 1 MB limit") from None
        description = raw.get("description") or ""
        if not isinstance(description, str) or len(description) > MAX_METADATA_TEXT:
            raise ValidationError(f"{where} description is invalid")
        prepared.append(
            {"label": label, "kind": kind, "value": value, "description": description}
        )
    return prepared


def _field_ref(index: int, raw: Any) -> str:
    """Safe positional reference for a field in an error message.

    Caller-supplied label strings are never echoed: a hostile or accidental
    label could carry a secret or control characters, and errors travel to
    logs and MCP tool results. Labels are only named in messages when they
    match the entry type's own field catalog (server-controlled text).
    """
    return f"fields[{index}]"


def _check_required_fields(prepared: list[dict[str, Any]], entry_type: str) -> None:
    spec = get_type(entry_type)
    labels = {f["label"] for f in prepared}
    for fs in spec.fields:
        if fs.required and fs.label not in labels:
            raise ValidationError(f"Missing required field: {fs.label}")
    for index, f in enumerate(prepared):
        matched = next((fs for fs in spec.fields if fs.label == f["label"]), None)
        if matched is not None and matched.kind != f["kind"]:
            # Only the type catalog's own label (server text) is named here.
            raise ValidationError(f"Field {matched.label} must be a {matched.kind} field")
        if matched is None:
            raise ValidationError(
                f"fields[{index}] is not a field of entry type {entry_type}"
            )


def _check_values_present(prepared: list[dict[str, Any]]) -> None:
    missing = sorted(
        f["label"]
        for f in prepared
        if f.get("value") is None and _is_known_label(f["label"])
    )
    if missing:
        raise ValidationError(
            "Deposited values are required for: " + ", ".join(missing)
        )
    for index, f in enumerate(prepared):
        if f.get("value") is None:
            raise ValidationError(f"A deposited value is required for fields[{index}]")


def _known_labels() -> set[str]:
    return {
        fs.label for entry_type in type_names() for fs in get_type(entry_type).fields
    }


def _is_known_label(label: str) -> bool:
    return label in _known_labels()


def _encode_value_for_deposit(value: str | bytes | None) -> str | dict[str, str] | None:
    if value is None:
        # Placeholder: the value is supplied later in the write-only deposit body.
        return None
    if isinstance(value, bytes):
        return {_BYTES_TAG: base64.b64encode(value).decode("ascii")}
    return value


def _decode_value_from_deposit(value: Any) -> str | bytes | None:
    if value is None:
        return None
    if isinstance(value, dict) and set(value.keys()) == {_BYTES_TAG}:
        try:
            return base64.b64decode(value[_BYTES_TAG].encode("ascii"))
        except Exception as exc:
            raise ValidationError("Deposited value is invalid") from exc
    if isinstance(value, str):
        return value
    raise ValidationError("Deposited value is invalid")


def _encode_deposit_fields(prepared: list[dict[str, Any]]) -> str:
    return json.dumps(
        [
            {
                "label": f["label"],
                "kind": f["kind"],
                "description": f["description"],
                "value": _encode_value_for_deposit(f["value"]),
            }
            for f in prepared
        ]
    )


def _decode_deposit_fields(raw: str) -> list[dict[str, Any]]:
    items = json.loads(raw)
    return [
        {
            "label": item["label"],
            "kind": item["kind"],
            "description": item.get("description", ""),
            "value": _decode_value_from_deposit(item["value"]),
        }
        for item in items
    ]


@dataclass(frozen=True)
class IssuedDeposit:
    ticket: str
    expires_at: str
    lifetime_seconds: int
    action: str
    path: str


@dataclass(frozen=True)
class RedemptionResult:
    action: str
    entry: Entry
    revision: int
    created: bool = False
    field: str | None = None


class _Refusal(Exception):
    """Internal: roll back the redemption transaction and audit as refused."""

    def __init__(self, reason: str, row: Any | None = None, *, source_ip: str | None = None):
        super().__init__(reason)
        self.reason = reason
        self.row = row
        self.source_ip = source_ip


class MaintenanceService:
    """Agent-facing maintenance operations and owner retirement decisions."""

    def __init__(self, vault: Vault, *, clock: Any = None, limiter: Any = None) -> None:
        self._vault = vault
        self._clock = clock or _utc_now
        self._limiter = limiter

    def _db(self) -> Database:
        return self._vault._require_unlocked()

    def _now(self) -> datetime:
        return self._clock()

    def _limits(self) -> dict[str, int]:
        db = self._db()
        row = db.query_one("SELECT limits FROM settings WHERE id = 1")
        limits: dict[str, int] = {}
        if row is not None and row["limits"]:
            try:
                raw = json.loads(row["limits"])
                if isinstance(raw, dict):
                    limits = {k: v for k, v in raw.items() if isinstance(v, int)}
            except (TypeError, ValueError):
                limits = {}
        return limits

    def _deposit_ttl(self) -> int:
        ttl = self._limits().get("deposit_link_lifetime_seconds", DEFAULT_DEPOSIT_TTL_SECONDS)
        if not isinstance(ttl, int) or isinstance(ttl, bool):
            ttl = DEFAULT_DEPOSIT_TTL_SECONDS
        return max(MIN_DEPOSIT_TTL_SECONDS, min(MAX_DEPOSIT_TTL_SECONDS, ttl))

    def _token_name(self, db: Database, token_id: str | None) -> str | None:
        if not token_id:
            return None
        row = db.query_one("SELECT name FROM agent_tokens WHERE id = ?", (token_id,))
        return str(row["name"]) if row else None

    def _audit(
        self,
        action: str,
        outcome: str,
        *,
        token_id: str | None = None,
        token_name: str | None = None,
        entry_id: str | None = None,
        entry_name: str | None = None,
        field: str | None = None,
        source_address: str | None = None,
    ) -> None:
        ActivityLog(self._db()).record(
            action,
            outcome,
            token_id=token_id,
            token_name=token_name,
            entry_id=entry_id,
            entry_name=entry_name,
            field=field,
            source_address=source_address,
        )

    def _denied_audit(
        self,
        action: str,
        *,
        token_id: str | None = None,
        token_name: str | None = None,
        entry_id: str | None = None,
        entry_name: str | None = None,
        field: str | None = None,
        source_address: str | None = None,
    ) -> None:
        # Denial rows must never mask the caller's real error.
        with contextlib.suppress(HubError):
            self._audit(
                action,
                "denied",
                token_id=token_id,
                token_name=token_name,
                entry_id=entry_id,
                entry_name=entry_name,
                field=field,
                source_address=source_address,
            )

    # ---- token and grant checks -----------------------------------------
    def _live_token(self, token: AgentToken, scope: str) -> AgentToken:
        """Re-read the token so a revocation or grant change takes effect now."""
        db = self._db()
        row = db.query_one("SELECT * FROM agent_tokens WHERE id = ?", (token.id,))
        if row is None:
            raise TokenError("Invalid token")
        if row["revoked_at"] is not None:
            raise TokenError("Token has been revoked")
        grant = db.query_one(
            "SELECT revoked_at FROM token_grants WHERE token_id = ? AND scope = ?",
            (token.id, scope),
        )
        if grant is None or grant["revoked_at"] is not None:
            raise GrantDeniedError(f"Token does not have the {scope} grant")
        fresh = self._vault._get_tokens()._row_to_token(row)
        return fresh

    @staticmethod
    def _check_scope_in_tx(conn: Any, token_id: str, scope: str) -> None:
        tok = conn.execute(
            "SELECT revoked_at FROM agent_tokens WHERE id = ?", (token_id,)
        ).fetchone()
        if tok is None:
            raise TokenError("Invalid token")
        if tok["revoked_at"] is not None:
            raise TokenError("Token has been revoked")
        grant = conn.execute(
            "SELECT revoked_at FROM token_grants WHERE token_id = ? AND scope = ?",
            (token_id, scope),
        ).fetchone()
        if grant is None or grant["revoked_at"] is not None:
            raise GrantDeniedError(f"Token does not have the {scope} grant")

    @staticmethod
    def _authorize_entry_in_tx(
        conn: Any, token_id: str, scope: str, entry_row: Any
    ) -> AccessDecision:
        """Authoritative in-transaction authorization for an entry-target action.

        Reads the live token, grants and entry from the transaction connection and
        applies the shared reciprocal-scope decision. Missing grant keeps the
        GRANT_DENIED shape; a live grant whose entry is outside scope is hidden as
        a generic not-found by the caller.
        """
        token_row = conn.execute(
            "SELECT * FROM agent_tokens WHERE id = ?", (token_id,)
        ).fetchone()
        if token_row is None:
            raise TokenError("Invalid token")
        if token_row["revoked_at"] is not None:
            raise TokenError("Token has been revoked")
        decision = decision_from_rows(conn, token_row, entry_row)
        flags = decision.grants.get(scope) or {}
        if not flags.get("granted"):
            raise GrantDeniedError(f"Token does not have the {scope} grant")
        return decision

    def _resolve_entry_in_tx(self, conn: Any, ref: str) -> Any:
        row = conn.execute("SELECT * FROM entries WHERE id = ?", (ref,)).fetchone()
        if row is None:
            row = conn.execute(
                "SELECT * FROM entries WHERE name_ci = ?", (ref.casefold(),)
            ).fetchone()
        if row is None:
            raise NotFoundError("Entry not found")
        if row["state"] != "active":
            raise NotFoundError("Entry not found")
        return row

    # ---- deposit issuing -------------------------------------------------
    def issue_deposit(
        self,
        *,
        token: AgentToken,
        action: str,
        source_ip: str | None,
        entry_ref: str | None = None,
        entry_type: str | None = None,
        fields: Any = None,
        metadata: Any = None,
        expected_revision: int | None = None,
        target_field: str | None = None,
    ) -> IssuedDeposit:
        """Create a short-lived single-use write-only deposit ticket.

        The ticket is bound to the requesting token, the requesting source IP (when
        the server reports one), the action, the target entry/revision (rotation)
        and the validated payload. Only a hash of the ticket is stored.
        """
        if action not in {SCOPE_CREATE_ENTRY, SCOPE_ROTATE_SECRET}:
            raise ValidationError("Unsupported deposit action")
        try:
            fresh = self._live_token(token, action)
        except HubError:
            self._denied_audit(
                "deposit_issued",
                token_id=token.id,
                token_name=token.name,
                source_address=source_ip,
            )
            raise
        db = self._db()
        prepared_fields: list[dict[str, Any]] = []
        cleaned_metadata: dict[str, Any] = {}
        resolved_entry_ref: str | None = None
        resolved_entry_type: str | None = None
        revision_bound: int | None = None
        bound_target_field: str | None = None

        if action == SCOPE_CREATE_ENTRY:
            if not isinstance(entry_type, str) or not entry_type.strip():
                raise ValidationError("entry_type is required for create_entry")
            cleaned_metadata = validate_entry_metadata_for_agent(metadata, entry_type=entry_type)
            resolved_entry_type = entry_type
            spec = get_type(entry_type)
            supplied = fields
            if not supplied:
                # Default to every field of the type so a client can omit the
                # argument and supply all values in the deposit body.
                supplied = [{"label": fs.label} for fs in spec.fields]
            prepared_fields = validate_deposit_fields(
                supplied, entry_type=entry_type, allow_protected=True
            )
            _check_required_fields(prepared_fields, entry_type)
            clash = db.query_one(
                "SELECT id FROM entries WHERE name_ci = ?",
                (cleaned_metadata["name"].casefold(),),
            )
            if clash is not None:
                raise DuplicateNameError("An entry with this name already exists")
        else:
            if not isinstance(entry_ref, str) or not entry_ref.strip():
                raise ValidationError("entry is required for rotate_secret")
            if not isinstance(target_field, str) or not target_field.strip():
                raise ValidationError("field is required for rotate_secret")
            if fields is not None:
                raise ValidationError(
                    "rotate_secret deposits exactly one value selecting the field with the "
                    "field argument; do not send a fields list"
                )
            if metadata:
                raise ValidationError("metadata is not accepted for rotate_secret")
            if (
                not isinstance(expected_revision, int)
                or isinstance(expected_revision, bool)
                or expected_revision < 1
            ):
                raise ValidationError("expected_revision is required for rotate_secret")
            with db.transaction() as conn:
                row = self._resolve_entry_in_tx(conn, entry_ref.strip())
                decision = self._authorize_entry_in_tx(
                    conn, fresh.id, SCOPE_ROTATE_SECRET, row
                )
                if not decision.in_scope:
                    raise NotFoundError("Entry not found")
                if not decision.non_owner_only:
                    raise ProtectedEntryError("Owner-only entries are protected")
                frow = conn.execute(
                    "SELECT kind FROM fields WHERE entry_id = ? AND label = ?",
                    (row["id"], target_field.strip()),
                ).fetchone()
                if frow is None:
                    raise NotFoundError("Field not found")
                if frow["kind"] != "secret":
                    raise ValidationError("Only secret fields can be rotated")
                if int(row["revision"]) != expected_revision:
                    raise revision_conflict(expected_revision, int(row["revision"]))
                resolved_entry_ref = row["id"]
                resolved_entry_type = row["type"]
                revision_bound = expected_revision
                bound_target_field = target_field.strip()
        return self._store_deposit(
            db=db,
            fresh=fresh,
            action=action,
            source_ip=source_ip,
            entry_ref=resolved_entry_ref,
            entry_type=resolved_entry_type,
            prepared_fields=prepared_fields,
            metadata=cleaned_metadata,
            expected_revision=revision_bound,
            target_field=bound_target_field,
        )

    def _store_deposit(
        self,
        *,
        db: Database,
        fresh: AgentToken,
        action: str,
        source_ip: str | None,
        entry_ref: str | None,
        entry_type: str | None,
        prepared_fields: list[dict[str, Any]],
        metadata: dict[str, Any],
        expected_revision: int | None,
        target_field: str | None,
    ) -> IssuedDeposit:
        lifetime = self._deposit_ttl()
        now = self._now()
        expires_at = _iso(now + timedelta(seconds=lifetime))
        raw_ticket = secrets.token_urlsafe(DEPOSIT_TOKEN_BYTES)
        ticket_hash = _hash_ticket(raw_ticket)
        fields_blob = _encode_deposit_fields(prepared_fields)
        metadata_blob = json.dumps(metadata, sort_keys=True)
        created_at = _iso(now)
        entry_name: str | None = None
        if entry_ref is not None:
            row = db.query_one("SELECT name FROM entries WHERE id = ?", (entry_ref,))
            entry_name = row["name"] if row else None
        with db.transaction() as conn:
            conn.execute(
                "INSERT INTO mcp_deposits (ticket_hash, token_id, source_ip, action, entry_ref, "
                "entry_type, fields, metadata, expected_revision, target_field, created_at, "
                "expires_at, consumed_at, outcome) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL)",
                (
                    ticket_hash,
                    fresh.id,
                    source_ip,
                    action,
                    entry_ref,
                    entry_type,
                    fields_blob,
                    metadata_blob,
                    expected_revision,
                    target_field,
                    created_at,
                    expires_at,
                ),
            )
            conn.execute(
                "UPDATE agent_tokens SET last_used_at = ?, "
                "last_used_entry = COALESCE(?, last_used_entry) WHERE id = ?",
                (created_at, entry_ref, fresh.id),
            )
            ActivityLog(db).record(
                "deposit_issued",
                "ok",
                token_id=fresh.id,
                token_name=fresh.name,
                entry_id=entry_ref,
                entry_name=entry_name,
                field=target_field,
                source_address=source_ip,
            )
        return IssuedDeposit(
            ticket=raw_ticket,
            expires_at=expires_at,
            lifetime_seconds=lifetime,
            action=action,
            path=f"/deposit/{raw_ticket}",
        )

    # ---- deposit redemption ----------------------------------------------
    def redeem_deposit(
        self,
        raw_ticket: str,
        *,
        source_ip: str | None = None,
        payload: Any = None,
        body_action: str | None = None,
    ) -> RedemptionResult:
        """Consume a deposit ticket once and apply its action atomically.

        ``payload`` is the value (rotate_secret) or validated field list
        (create_entry) supplied in the write-only HTTP body. When omitted the
        payload stored at issue time is used. Every authentication/state refusal
        raises the same DepositGoneError (HTTP 410 shape) so a caller cannot tell
        unknown, expired, used, wrong-address or revoked apart.
        """
        self._db()
        if not isinstance(raw_ticket, str) or not raw_ticket:
            self._audit("deposit_refused", "warning", source_address=source_ip)
            raise DepositGoneError()
        per_ip_limit = int(self._limits().get("deposit_per_ip_per_minute", 60))
        if self._limiter is not None and not self._limiter.allow(
            f"deposit-ip:{source_ip or 'unknown'}",
            max_events=per_ip_limit,
            window_seconds=60,
        ):
            self._audit("deposit_refused", "warning", source_address=source_ip)
            raise DepositGoneError()
        ticket_hash = _hash_ticket(raw_ticket)
        now = self._now()
        try:
            result = self._redeem_in_tx(
                ticket_hash,
                source_ip=source_ip,
                now=now,
                payload=payload,
                body_action=body_action,
            )
        except _Refusal as refusal:
            if refusal.source_ip is None:
                refusal.source_ip = source_ip
            self._audit_refusal(refusal)
            if refusal.reason == "grant_revoked" and refusal.row is not None:
                # A ticket whose scope/token eligibility vanished at redeem (for
                # any reason, including paths without triggers) is permanently
                # invalidated in the durable ledger and burned, so a later
                # re-grant or restore cannot revive it.
                with contextlib.suppress(HubError), self._db().transaction() as conn:
                    conn.execute(
                        "INSERT OR IGNORE INTO deposit_invalidations "
                        "(ticket_hash, reason, invalidated_at) VALUES (?, 'scope_removed', ?)",
                        (ticket_hash, _iso(now)),
                    )
                    conn.execute(
                        "UPDATE mcp_deposits SET consumed_at = COALESCE(consumed_at, ?), "
                        "outcome = COALESCE(outcome, 'invalidated') "
                        "WHERE ticket_hash = ? AND consumed_at IS NULL",
                        (_iso(now), ticket_hash),
                    )
            raise DepositGoneError() from None
        return result

    def _audit_refusal(self, refusal: _Refusal) -> None:
        if refusal.row is None:
            self._audit("deposit_refused", "warning", source_address=refusal.source_ip)
            return
        db = self._db()
        self._audit(
            "deposit_refused",
            "warning",
            token_id=refusal.row["token_id"],
            token_name=self._token_name(db, refusal.row["token_id"]),
            entry_id=refusal.row["entry_ref"],
            field=refusal.row["target_field"],
            source_address=refusal.source_ip,
        )

    def _redeem_in_tx(
        self,
        ticket_hash: str,
        *,
        source_ip: str | None,
        now: datetime,
        payload: Any = None,
        body_action: str | None = None,
    ) -> RedemptionResult:
        db = self._db()
        try:
            with db.transaction() as conn:
                row = conn.execute(
                    "SELECT * FROM mcp_deposits WHERE ticket_hash = ?", (ticket_hash,)
                ).fetchone()
                if row is None:
                    raise _Refusal("unknown", None)
                refusal = self._deposit_refusal_reason(
                    conn, row, source_ip=source_ip, now=now
                )
                if refusal is not None:
                    raise _Refusal(refusal, row)
                action = row["action"]
                if body_action is not None and body_action != action:
                    raise _Refusal("wrong_action", row)
                token_id = row["token_id"]
                token_name = self._token_name(db, token_id)
                try:
                    self._check_scope_in_tx(conn, token_id, action)
                except HubError:
                    raise _Refusal("grant_revoked", row) from None
                # Validate the posted value(s) before consuming the ticket; a bad
                # value is a normal 400 validation error, not a burned ticket.
                self._validate_payload_for_action(row, payload)
                if action == SCOPE_CREATE_ENTRY:
                    self._validate_create_complete(row, payload)
                cur = conn.execute(
                    "UPDATE mcp_deposits SET consumed_at = ? "
                    "WHERE ticket_hash = ? AND consumed_at IS NULL",
                    (_iso(now), ticket_hash),
                )
                if cur.rowcount != 1:
                    raise _Refusal("used", row)
                # State-dependent business failures (stale revision, entry gone,
                # protected, duplicate name) burn the ticket and are reported as
                # their real structured errors on the first attempt; later
                # attempts of the same ticket hit the uniform used 410.
                if action == SCOPE_CREATE_ENTRY:
                    result = self._apply_create_in_tx(
                        conn,
                        row,
                        now=now,
                        token_id=token_id,
                        token_name=token_name,
                        source_ip=source_ip,
                        payload=payload,
                    )
                elif action == SCOPE_ROTATE_SECRET:
                    result = self._apply_rotate_in_tx(
                        conn,
                        row,
                        now=now,
                        token_id=token_id,
                        token_name=token_name,
                        source_ip=source_ip,
                        payload=payload,
                    )
                else:
                    raise _Refusal("unknown_action", row)
                conn.execute(
                    "UPDATE mcp_deposits SET outcome = ? WHERE ticket_hash = ?",
                    ("applied", ticket_hash),
                )
        except (_Refusal, ValidationError):
            # Refusals raise _Refusal (converted to uniform DEPOSIT_GONE) and bad
            # body values raise ValidationError; neither burns the ticket.
            raise
        except HubError:
            # State-dependent business failure (stale revision, entry gone,
            # protected, duplicate name): transaction rolled back with no secret
            # written. Burn the ticket and report the real structured error once;
            # later attempts of the same ticket hit the uniform used 410.
            with contextlib.suppress(HubError), db.transaction() as conn2:
                conn2.execute(
                    "UPDATE mcp_deposits SET consumed_at = COALESCE(consumed_at, ?), "
                    "outcome = 'refused' WHERE ticket_hash = ?",
                    (_iso(now), ticket_hash),
                )
            raise
        return result

    @staticmethod
    def _validate_create_complete(row: Any, payload: Any) -> None:
        entry_type = row["entry_type"]
        prepared = [dict(p) for p in _decode_deposit_fields(row["fields"])]
        if payload is not None:
            by_label = {p["label"]: p for p in prepared}
            for item in payload:
                label = item.get("label")
                if label in by_label and item.get("value") is not None:
                    by_label[label]["value"] = item["value"]
        if payload is None:
            missing = [p["label"] for p in prepared if p.get("value") is None]
            if missing:
                raise ValidationError(
                    "Deposited values are required for: " + ", ".join(sorted(missing))
                )
        _check_required_fields(prepared, entry_type)
        _check_values_present(prepared)

    @staticmethod
    def _validate_payload_for_action(row: Any, payload: Any) -> None:
        if payload is None:
            return
        if row["action"] == SCOPE_CREATE_ENTRY:
            if not isinstance(payload, list) or not payload:
                raise ValidationError("fields must be a non-empty list")
            declared = {p["label"]: p for p in _decode_deposit_fields(row["fields"])}
            for index, item in enumerate(payload):
                where = f"fields[{index}]"
                if not isinstance(item, dict) or not isinstance(item.get("label"), str):
                    raise ValidationError("Each field must be an object with a label")
                label = item["label"]
                base = declared.get(label)
                if base is None:
                    raise ValidationError(f"{where} was not declared for this deposit")
                value = item.get("value")
                if value is None:
                    continue
                if base["kind"] == "plain" and not isinstance(value, str):
                    raise ValidationError(f"{where} is a plain field and must be text")
                if base["kind"] == "secret" and not isinstance(value, (str, bytes)):
                    raise ValidationError(f"{where} value is invalid")
                try:
                    validate_value(value)
                except ValidationError:
                    raise ValidationError(f"{where} exceeds the 1 MB limit") from None
        elif row["action"] == SCOPE_ROTATE_SECRET:
            if not isinstance(payload, (str, bytes)):
                raise ValidationError("Deposited value must be text or bytes")
            try:
                validate_value(payload)
            except ValidationError:
                raise ValidationError("Deposited value exceeds the 1 MB limit") from None

    @staticmethod
    def _deposit_refusal_reason(
        conn: Any, row: Any, *, source_ip: str | None, now: datetime
    ) -> str | None:
        if row["consumed_at"] is not None:
            return "used"
        # The durable invalidation ledger is authoritative: a ticket invalidated
        # by scope removal, token revocation or restore stays dead forever, even
        # if a later write cleared the row's usage columns.
        if conn.execute(
            "SELECT 1 FROM deposit_invalidations WHERE ticket_hash = ?",
            (row["ticket_hash"],),
        ).fetchone() is not None:
            return "used"
        if _parse_iso(row["expires_at"]) <= now:
            return "expired"
        bound_ip = row["source_ip"]
        if bound_ip and source_ip and bound_ip != source_ip:
            return "wrong_address"
        return None

    def _apply_create_in_tx(
        self,
        conn: Any,
        deposit: Any,
        *,
        now: datetime,
        token_id: str,
        token_name: str | None,
        source_ip: str | None,
        payload: Any = None,
    ) -> RedemptionResult:
        entry_type = deposit["entry_type"]
        metadata = json.loads(deposit["metadata"])
        prepared = _decode_deposit_fields(deposit["fields"])
        if payload is not None:
            if not isinstance(payload, list):
                raise ValidationError("fields must be a list")
            supplied = {p["label"]: p for p in prepared}
            merged: list[dict[str, Any]] = [dict(p) for p in prepared]
            by_label = {p["label"]: p for p in merged}
            for index, item in enumerate(payload):
                where = f"fields[{index}]"
                if not isinstance(item, dict) or not isinstance(item.get("label"), str):
                    raise ValidationError("Each field must be an object with a label")
                label = item["label"]
                if label not in supplied or label not in by_label:
                    raise ValidationError(f"{where} was not declared for this deposit")
                base = by_label[label]
                value = item.get("value")
                if value is None:
                    continue
                if base["kind"] == "secret":
                    if not isinstance(value, (str, bytes)):
                        raise ValidationError(f"{where} value is invalid")
                else:
                    if not isinstance(value, str):
                        raise ValidationError(f"{where} is a plain field and must be text")
                try:
                    validate_value(value)
                except ValidationError:
                    raise ValidationError(f"{where} exceeds the 1 MB limit") from None
                base["value"] = value
            prepared = merged
        _check_required_fields(prepared, entry_type)
        _check_values_present(prepared)
        existing = conn.execute(
            "SELECT id FROM entries WHERE name_ci = ?", (metadata["name"].casefold(),)
        ).fetchone()
        if existing is not None:
            raise DuplicateNameError("An entry with this name already exists")
        # The creating token is the only token allowed to use the new entry so a
        # create_entry grant cannot mint an entry that hands a destination or usage
        # to tokens the owner did not authorize.
        # (allowed_token_ids is set to [token_id] below.)
        entry_id = str(uuid.uuid4())
        now_iso = _iso(now)
        modes = default_modes_for_type(entry_type)
        try:
            conn.execute(
                "INSERT INTO entries (id, name, name_ci, aliases, type, description, "
                "usage_notes, environment, allowed_modes, state, revision, created_at, "
                "updated_at, allowed_token_ids) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', 1, ?, ?, ?)",
                (
                    entry_id,
                    metadata["name"],
                    metadata["name"].casefold(),
                    json.dumps(metadata.get("aliases", [])),
                    entry_type,
                    metadata.get("description", ""),
                    metadata.get("usage_notes", ""),
                    metadata.get("environment"),
                    json.dumps({m: True for m in sorted(modes)}),
                    now_iso,
                    now_iso,
                    json.dumps([token_id]),
                ),
            )
        except Exception as exc:
            if "unique" in str(exc).lower() and "name_ci" in str(exc).lower():
                raise DuplicateNameError("An entry with this name already exists") from exc
            raise
        for position, f in enumerate(prepared):
            field_id = str(uuid.uuid4())
            conn.execute(
                "INSERT INTO fields (id, entry_id, label, description, kind, value, position) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    field_id,
                    entry_id,
                    f["label"],
                    f["description"],
                    f["kind"],
                    f["value"],
                    position,
                ),
            )
            if f["kind"] == "secret":
                conn.execute(
                    "INSERT INTO field_versions (field_id, version, value, created_at) "
                    "VALUES (?, 1, ?, ?)",
                    (field_id, f["value"], now_iso),
                )
        conn.execute(
            "UPDATE agent_tokens SET last_used_at = ?, last_used_entry = ? WHERE id = ?",
            (now_iso, entry_id, token_id),
        )
        ActivityLog(self._db()).record(
            "create_entry",
            "ok",
            token_id=token_id,
            token_name=token_name,
            entry_id=entry_id,
            entry_name=metadata["name"],
            source_address=source_ip,
        )
        ActivityLog(self._db()).record(
            "deposit_redeemed",
            "ok",
            token_id=token_id,
            token_name=token_name,
            entry_id=entry_id,
            entry_name=metadata["name"],
            source_address=source_ip,
        )
        entry = self._vault.get_entry(entry_id)
        return RedemptionResult(
            action=SCOPE_CREATE_ENTRY, entry=entry, revision=entry.revision, created=True
        )

    def _apply_rotate_in_tx(
        self,
        conn: Any,
        deposit: Any,
        *,
        now: datetime,
        token_id: str,
        token_name: str | None,
        source_ip: str | None,
        payload: Any = None,
    ) -> RedemptionResult:
        entry_id = deposit["entry_ref"]
        row = conn.execute("SELECT * FROM entries WHERE id = ?", (entry_id,)).fetchone()
        if row is None or row["state"] != "active":
            raise _Refusal("entry_unavailable", deposit)
        try:
            decision = self._authorize_entry_in_tx(conn, token_id, SCOPE_ROTATE_SECRET, row)
        except HubError:
            # Revoked token or withdrawn scope at redeem: uniformly gone and the
            # ticket is permanently invalidated (grant_revoked path in redeem).
            raise _Refusal("grant_revoked", deposit) from None
        if not decision.in_scope:
            raise _Refusal("grant_revoked", deposit)
        if not decision.non_owner_only:
            raise _Refusal("protected_entry", deposit)
        entry_name = row["name"]
        field_label = deposit["target_field"]
        frow = conn.execute(
            "SELECT * FROM fields WHERE entry_id = ? AND label = ?", (entry_id, field_label)
        ).fetchone()
        if frow is None:
            raise NotFoundError("Field not found")
        if frow["kind"] != "secret":
            raise ValidationError("Only secret fields can be rotated")
        expected = deposit["expected_revision"]
        current_revision = int(row["revision"])
        if expected is not None and current_revision != expected:
            raise revision_conflict(expected, current_revision)
        if payload is not None:
            new_value = payload
        else:
            prepared = _decode_deposit_fields(deposit["fields"])
            if len(prepared) != 1 or prepared[0]["kind"] != "secret":
                raise ValidationError("Deposited payload must contain exactly one secret value")
            new_value = prepared[0]["value"]
        if not isinstance(new_value, (str, bytes)):
            raise ValidationError("Deposited value is invalid")
        try:
            validate_value(new_value)
        except ValidationError:
            raise ValidationError("Deposited value exceeds the 1 MB limit") from None
        maxrow = conn.execute(
            "SELECT COALESCE(MAX(version), 0) AS m FROM field_versions WHERE field_id = ?",
            (frow["id"],),
        ).fetchone()
        next_version = int(maxrow["m"]) + 1
        now_iso = _iso(now)
        conn.execute("UPDATE fields SET value = ? WHERE id = ?", (new_value, frow["id"]))
        conn.execute(
            "INSERT INTO field_versions (field_id, version, value, created_at) "
            "VALUES (?, ?, ?, ?)",
            (frow["id"], next_version, new_value, now_iso),
        )
        conn.execute(
            "DELETE FROM field_versions WHERE field_id = ? AND version NOT IN ("
            "SELECT version FROM field_versions WHERE field_id = ? "
            "ORDER BY version DESC LIMIT ?)",
            (frow["id"], frow["id"], MAX_VERSIONS),
        )
        cur = conn.execute(
            "UPDATE entries SET revision = revision + 1, updated_at = ?, last_used_at = ?, "
            "last_used_by_token = ? WHERE id = ? AND revision = ?",
            (now_iso, now_iso, token_id, entry_id, current_revision),
        )
        if cur.rowcount != 1:
            raise read_revision_conflict(conn, entry_id, current_revision)
        conn.execute(
            "UPDATE agent_tokens SET last_used_at = ?, last_used_entry = ? WHERE id = ?",
            (now_iso, entry_id, token_id),
        )
        ActivityLog(self._db()).record(
            "rotate_secret",
            "ok",
            token_id=token_id,
            token_name=token_name,
            entry_id=entry_id,
            entry_name=entry_name,
            field=field_label,
            source_address=source_ip,
        )
        ActivityLog(self._db()).record(
            "deposit_redeemed",
            "ok",
            token_id=token_id,
            token_name=token_name,
            entry_id=entry_id,
            entry_name=entry_name,
            field=field_label,
            source_address=source_ip,
        )
        entry = self._vault.get_entry(entry_id)
        return RedemptionResult(
            action=SCOPE_ROTATE_SECRET,
            entry=entry,
            revision=entry.revision,
            field=field_label,
        )

    # ---- metadata update -------------------------------------------------
    def update_entry_metadata(
        self,
        *,
        token: AgentToken,
        entry_ref: str,
        patch: Any,
        expected_revision: int,
        source_ip: str | None = None,
    ) -> Entry:
        if (
            not isinstance(expected_revision, int)
            or isinstance(expected_revision, bool)
            or expected_revision < 1
        ):
            self._denied_audit(
                "update_entry_metadata",
                token_id=token.id,
                token_name=token.name,
                entry_id=_maybe_entry_id(self._db(), entry_ref),
                source_address=source_ip,
            )
            raise ValidationError("expected_revision must be a positive integer")
        cleaned = validate_metadata_patch(patch)
        try:
            fresh = self._live_token(token, SCOPE_UPDATE_ENTRY_METADATA)
        except HubError:
            self._denied_audit(
                "update_entry_metadata",
                token_id=token.id,
                token_name=token.name,
                entry_id=_maybe_entry_id(self._db(), entry_ref),
                source_address=source_ip,
            )
            raise
        db = self._db()
        entry_id: str
        entry_name: str
        try:
            with db.transaction() as conn:
                self._check_scope_in_tx(conn, fresh.id, SCOPE_UPDATE_ENTRY_METADATA)
                row = self._resolve_entry_in_tx(conn, entry_ref)
                decision = self._authorize_entry_in_tx(
                    conn, fresh.id, SCOPE_UPDATE_ENTRY_METADATA, row
                )
                if not decision.in_scope:
                    raise NotFoundError("Entry not found")
                if not decision.non_owner_only:
                    raise ProtectedEntryError("Owner-only entries are protected")
                entry_id = row["id"]
                entry_name = row["name"]
                current_revision = int(row["revision"])
                if current_revision != expected_revision:
                    raise revision_conflict(expected_revision, current_revision)
                now_iso = _iso(self._now())
                new_aliases = (
                    json.dumps(cleaned["aliases"]) if "aliases" in cleaned else row["aliases"]
                )
                new_description = (
                    cleaned["description"] if "description" in cleaned else row["description"]
                )
                new_usage = (
                    cleaned["usage_notes"] if "usage_notes" in cleaned else row["usage_notes"]
                )
                cur = conn.execute(
                    "UPDATE entries SET aliases = ?, description = ?, usage_notes = ?, "
                    "revision = revision + 1, updated_at = ? WHERE id = ? AND revision = ?",
                    (new_aliases, new_description, new_usage, now_iso, entry_id, expected_revision),
                )
                if cur.rowcount != 1:
                    raise read_revision_conflict(conn, entry_id, expected_revision)
                if "ip_address" in cleaned:
                    ip_row = conn.execute(
                        "SELECT id, kind FROM fields WHERE entry_id = ? AND label = ?",
                        (entry_id, IP_ADDRESS_FIELD),
                    ).fetchone()
                    if ip_row is None:
                        posrow = conn.execute(
                            "SELECT COALESCE(MAX(position), -1) + 1 AS p FROM fields "
                            "WHERE entry_id = ?",
                            (entry_id,),
                        ).fetchone()
                        conn.execute(
                            "INSERT INTO fields (id, entry_id, label, description, kind, value, "
                            "position) VALUES (?, ?, ?, ?, 'plain', ?, ?)",
                            (
                                str(uuid.uuid4()),
                                entry_id,
                                IP_ADDRESS_FIELD,
                                "Last known IP address (IPv4 or IPv6)",
                                cleaned["ip_address"],
                                int(posrow["p"]),
                            ),
                        )
                    elif ip_row["kind"] != "plain":
                        raise ValidationError("ip_address is not a plain metadata field")
                    else:
                        conn.execute(
                            "UPDATE fields SET value = ? WHERE id = ?",
                            (cleaned["ip_address"], ip_row["id"]),
                        )
                conn.execute(
                    "UPDATE agent_tokens SET last_used_at = ?, last_used_entry = ? WHERE id = ?",
                    (now_iso, entry_id, fresh.id),
                )
                ActivityLog(db).record(
                    "update_entry_metadata",
                    "ok",
                    token_id=fresh.id,
                    token_name=fresh.name,
                    entry_id=entry_id,
                    entry_name=entry_name,
                    source_address=source_ip,
                )
        except HubError:
            self._denied_audit(
                "update_entry_metadata",
                token_id=fresh.id,
                token_name=fresh.name,
                entry_id=_maybe_entry_id(db, entry_ref),
                source_address=source_ip,
            )
            raise
        return self._vault.get_entry(entry_id)

    # ---- retirement requests ---------------------------------------------
    def request_retirement(
        self,
        *,
        token: AgentToken,
        entry_ref: str,
        reason: Any = None,
        source_ip: str | None = None,
    ) -> RetirementRequest:
        cleaned_reason = validate_reason(reason)
        try:
            fresh = self._live_token(token, SCOPE_REQUEST_RETIREMENT)
        except HubError:
            self._denied_audit(
                "retirement_requested",
                token_id=token.id,
                token_name=token.name,
                entry_id=_maybe_entry_id(self._db(), entry_ref),
                source_address=source_ip,
            )
            raise
        db = self._db()
        try:
            with db.transaction() as conn:
                self._check_scope_in_tx(conn, fresh.id, SCOPE_REQUEST_RETIREMENT)
                row = self._resolve_entry_in_tx(conn, entry_ref)
                decision = self._authorize_entry_in_tx(
                    conn, fresh.id, SCOPE_REQUEST_RETIREMENT, row
                )
                if not decision.in_scope:
                    raise NotFoundError("Entry not found")
                if not decision.non_owner_only:
                    raise ProtectedEntryError("Owner-only entries are protected")
                existing = conn.execute(
                    "SELECT id FROM retirement_requests WHERE entry_id = ? "
                    "AND status = 'pending'",
                    (row["id"],),
                ).fetchone()
                if existing is not None:
                    raise RequestExistsError(
                        "A retirement request is already pending for this entry"
                    )
                request_id = str(uuid.uuid4())
                now_iso = _iso(self._now())
                conn.execute(
                    "INSERT INTO retirement_requests (id, entry_id, entry_name, entry_revision, "
                    "token_id, token_name, source_ip, reason, status, created_at, decided_at, "
                    "decided_by, decision_note) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, "
                    "NULL, NULL, NULL)",
                    (
                        request_id,
                        row["id"],
                        row["name"],
                        int(row["revision"]),
                        fresh.id,
                        fresh.name,
                        source_ip,
                        cleaned_reason,
                        now_iso,
                    ),
                )
                conn.execute(
                    "UPDATE agent_tokens SET last_used_at = ?, last_used_entry = ? WHERE id = ?",
                    (now_iso, row["id"], fresh.id),
                )
                ActivityLog(db).record(
                    "retirement_requested",
                    "ok",
                    token_id=fresh.id,
                    token_name=fresh.name,
                    entry_id=row["id"],
                    entry_name=row["name"],
                    source_address=source_ip,
                )
        except HubError:
            self._denied_audit(
                "retirement_requested",
                token_id=fresh.id,
                token_name=fresh.name,
                entry_id=_maybe_entry_id(db, entry_ref),
                source_address=source_ip,
            )
            raise
        return self.get_retirement_request(request_id)

    # ---- owner retirement queue ------------------------------------------
    @staticmethod
    def _row_to_request(row: Any) -> RetirementRequest:
        return RetirementRequest(
            id=row["id"],
            entry_id=row["entry_id"],
            entry_name=row["entry_name"],
            entry_revision=int(row["entry_revision"]),
            token_id=row["token_id"],
            token_name=row["token_name"],
            source_ip=row["source_ip"],
            reason=row["reason"],
            status=row["status"],
            created_at=row["created_at"],
            decided_at=row["decided_at"],
            decided_by=row["decided_by"],
            decision_note=row["decision_note"],
        )

    def get_retirement_request(self, request_id: str) -> RetirementRequest:
        row = self._db().query_one(
            "SELECT * FROM retirement_requests WHERE id = ?", (request_id,)
        )
        if row is None:
            raise NotFoundError("Retirement request not found")
        return self._row_to_request(row)

    def list_retirement_requests(self, *, status: str | None = None) -> list[RetirementRequest]:
        db = self._db()
        if status is not None:
            if status not in {"pending", "approved", "rejected"}:
                raise ValidationError("status must be pending, approved or rejected")
            rows = db.query(
                "SELECT * FROM retirement_requests WHERE status = ? "
                "ORDER BY created_at DESC",
                (status,),
            )
        else:
            rows = db.query("SELECT * FROM retirement_requests ORDER BY created_at DESC")
        return [self._row_to_request(r) for r in rows]

    def decide_retirement(
        self,
        request_id: str,
        *,
        approve: bool,
        decided_by: str = "owner",
        note: Any = None,
    ) -> RetirementRequest:
        """Approve (retire the entry) or reject a pending request atomically.

        Approval is strict: the entry must still be active at exactly the
        revision the request recorded, and the requesting token must still be
        live and hold the request_retirement grant. A stale or otherwise
        ineligible approval raises ConflictError and mutates nothing (the
        request stays pending so the owner can reject it or it can be renewed).
        Rejection is always allowed, including for stale requests and revoked
        tokens. All checks run inside one transaction so a concurrent edit,
        revocation or re-grant cannot slip between check and write.
        """
        if not isinstance(approve, bool):
            raise ValidationError("approve must be true or false")
        cleaned_note = validate_reason(note)
        db = self._db()
        now_iso = _iso(self._now())
        with db.transaction() as conn:
            row = conn.execute(
                "SELECT * FROM retirement_requests WHERE id = ?", (request_id,)
            ).fetchone()
            if row is None:
                raise NotFoundError("Retirement request not found")
            if row["status"] != "pending":
                raise ConflictError(
                    "Retirement request was already decided",
                    details={"status": row["status"]},
                )
            entry_row = conn.execute(
                "SELECT * FROM entries WHERE id = ?", (row["entry_id"],)
            ).fetchone()
            if entry_row is None:
                raise NotFoundError("Entry not found")
            if approve:
                if entry_row["state"] != "active":
                    raise ConflictError(
                        "Entry is no longer active; reject this request instead",
                        details={"state": entry_row["state"]},
                    )
                # Authorization before any revision detail: a token whose live
                # access or grant was withdrawn cannot approve a pending request,
                # and an out-of-scope entry stays hidden/generic.
                try:
                    decision = self._authorize_entry_in_tx(
                        conn, row["token_id"], SCOPE_REQUEST_RETIREMENT, entry_row
                    )
                except HubError as exc:
                    raise ConflictError(
                        "Requesting token is no longer eligible to request retirement",
                        details={"reason": exc.code},
                    ) from None
                if not decision.in_scope:
                    raise ConflictError(
                        "Requesting token is no longer eligible to request retirement",
                        details={"reason": "NOT_FOUND"},
                    )
                if not decision.non_owner_only:
                    raise ConflictError(
                        "Owner-only entries cannot be retired through an agent request",
                        details={"reason": ProtectedEntryError.code},
                    )
                current_revision = int(entry_row["revision"])
                if current_revision != int(row["entry_revision"]):
                    raise revision_conflict(int(row["entry_revision"]), current_revision)
                cur = conn.execute(
                    "UPDATE entries SET state = 'retired', revision = revision + 1, "
                    "updated_at = ? WHERE id = ? AND state = 'active' AND revision = ?",
                    (now_iso, entry_row["id"], current_revision),
                )
                if cur.rowcount != 1:
                    raise read_revision_conflict(conn, entry_row["id"], current_revision)
                ActivityLog(db).record(
                    "entry_retired",
                    "ok",
                    entry_id=entry_row["id"],
                    entry_name=entry_row["name"],
                )
                cur = conn.execute(
                    "UPDATE retirement_requests SET status = 'approved', decided_at = ?, "
                    "decided_by = ?, decision_note = ? WHERE id = ? AND status = 'pending'",
                    (now_iso, decided_by, cleaned_note, request_id),
                )
                if cur.rowcount != 1:
                    raise ConflictError("Retirement request was already decided")
                conn.execute(
                    "UPDATE retirement_requests SET status = 'rejected', decided_at = ?, "
                    "decided_by = ?, decision_note = ? WHERE entry_id = ? "
                    "AND status = 'pending' AND id != ?",
                    (
                        now_iso,
                        decided_by,
                        "Superseded by approved request",
                        entry_row["id"],
                        request_id,
                    ),
                )
                ActivityLog(db).record(
                    "retirement_approved",
                    "ok",
                    token_id=row["token_id"],
                    token_name=row["token_name"],
                    entry_id=entry_row["id"],
                    entry_name=entry_row["name"],
                )
            else:
                cur = conn.execute(
                    "UPDATE retirement_requests SET status = 'rejected', decided_at = ?, "
                    "decided_by = ?, decision_note = ? WHERE id = ? AND status = 'pending'",
                    (now_iso, decided_by, cleaned_note, request_id),
                )
                if cur.rowcount != 1:
                    raise ConflictError("Retirement request was already decided")
                ActivityLog(db).record(
                    "retirement_rejected",
                    "ok",
                    token_id=row["token_id"],
                    token_name=row["token_name"],
                    entry_id=entry_row["id"],
                    entry_name=entry_row["name"],
                )
        return self.get_retirement_request(request_id)


def _maybe_entry_id(db: Database, ref: str | None) -> str | None:
    if not isinstance(ref, str) or not ref.strip():
        return None
    try:
        row = db.query_one(
            "SELECT id FROM entries WHERE id = ? OR name_ci = ?",
            (ref.strip(), ref.strip().casefold()),
        )
    except HubError:
        return None
    return str(row["id"]) if row else None
