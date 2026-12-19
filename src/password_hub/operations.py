"""Shared helpers for hub-side API and SSH operations (phase 1 core engine).

Keeps entry configuration parsing, secret redaction, host-key pinning storage and
activity/token helpers in one place so both the API call engine and the SSH engine
enforce the same invariants. No helper here ever returns or logs a secret value.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .db import Database, utcnow
from .errors import HubModeNotAllowedError, NotFoundError, ValidationError
from .models import AgentToken, Entry, Field
from .tokens import entry_access_decision
from .vault import Vault

REDACTED = "[redacted]"


def plain_value(entry: Entry, label: str, default: str | None = None) -> str | None:
    """Read a plain field value by label, or the default when absent."""
    for field in entry.fields:
        if field.label == label:
            if field.kind != "plain":
                continue
            value = field.value
            if isinstance(value, bytes):
                return value.decode("utf-8", errors="replace")
            return value if value is not None else default
    return default


def bool_value(entry: Entry, label: str, *, default: bool = False) -> bool:
    raw = plain_value(entry, label)
    if raw is None or raw.strip() == "":
        return default
    lowered = raw.strip().lower()
    if lowered in {"1", "true", "yes", "on"}:
        return True
    if lowered in {"0", "false", "no", "off"}:
        return False
    raise ValidationError(f"Field {label} must be true or false")


def secret_value(entry: Entry, label: str) -> str | bytes | None:
    """Read a secret field value from an entry loaded with reveal_secrets=True."""
    for field in entry.fields:
        if field.label == label and field.kind == "secret":
            return field.value
    return None


def secret_text(entry: Entry, label: str) -> str | None:
    value = secret_value(entry, label)
    if value is None:
        return None
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return value


def has_field(entry: Entry, label: str) -> bool:
    return any(f.label == label for f in entry.fields)


def field_labels(entry: Entry) -> list[str]:
    return [f.label for f in entry.fields]


def all_secret_strings(entry: Entry) -> list[str]:
    """Every non-empty secret value as text, for redaction purposes only."""
    values: list[str] = []
    for field in entry.fields:
        if field.kind != "secret" or field.value is None:
            continue
        if isinstance(field.value, bytes):
            try:
                text = field.value.decode("utf-8")
            except UnicodeDecodeError:
                continue
        else:
            text = field.value
        if text:
            values.append(text)
    return values


def redact_text(text: str, secrets: list[str]) -> str:
    """Replace every occurrence of each secret with ``[redacted]``."""
    if not text:
        return text
    ordered = sorted({s for s in secrets if s}, key=len, reverse=True)
    result = text
    for secret in ordered:
        result = result.replace(secret, REDACTED)
    return result


def redact_headers(headers: dict[str, str], secrets: list[str]) -> dict[str, str]:
    return {name: redact_text(value, secrets) for name, value in headers.items()}


def redacted_output(raw: bytes, secrets: list[str], limit: int) -> tuple[str, bool]:
    """Cap raw output without exposing the prefix of a secret at the boundary.

    Callers must retain at least the longest encoded secret past the cap (or
    through EOF). Move the cut before intersecting secrets, including overlapping
    ones, before decoding and applying the ordinary whole-value redaction.
    """
    truncated = len(raw) > limit
    cut = min(limit, len(raw))
    encoded = [secret.encode("utf-8") for secret in secrets if secret]
    while cut:
        previous = cut
        for secret in encoded:
            start = raw.find(secret, max(0, cut - len(secret) + 1), cut + len(secret) - 1)
            if 0 <= start < cut and start + len(secret) > cut:
                cut = start
        if cut == previous:
            break
    return redact_text(raw[:cut].decode("utf-8", errors="replace"), secrets), truncated


def load_entry_for_operation(
    vault: Vault, entry_ref: str, *, token: AgentToken | None = None
) -> Entry:
    """Resolve an entry by id or name for a hub-mode operation.

    Metadata is loaded first. When an agent token is supplied, reciprocal scope
    is checked before any mode-specific error and before secret values are read,
    so an out-of-scope token gets the same generic not-found as a missing entry.
    Owner and test-connection callers omit ``token`` and keep their behavior.
    """
    store = vault._get_entries()
    try:
        entry = store.get(entry_ref, reveal_secrets=False)
    except NotFoundError:
        entry = store.get_by_name(entry_ref, reveal_secrets=False)
    if entry.state != "active":
        raise NotFoundError("Entry not found")
    if token is not None:
        decision = entry_access_decision(token, entry)
        if not decision.in_scope:
            raise NotFoundError("Entry not found")
        if not decision.hub:
            raise HubModeNotAllowedError("Hub mode is not enabled for this entry")
    elif "hub" not in entry.allowed_modes:
        raise HubModeNotAllowedError("Hub mode is not enabled for this entry")
    return store.get(entry.id, reveal_secrets=True)


def check_token_access(vault: Vault, token: AgentToken | None, entry: Entry) -> None:
    if token is None:
        return
    if not entry_access_decision(token, entry).hub:
        raise NotFoundError("Entry not found")


def pick_secret_field(entry: Entry, field_label: str | None) -> Field:
    if field_label is not None:
        for field in entry.fields:
            if field.label == field_label:
                if field.kind != "secret":
                    raise ValidationError("Selected field is not a secret field")
                return field
        raise NotFoundError("Field not found")
    for field in entry.fields:
        if field.label == "token" and field.kind == "secret":
            return field
    secret_fields = [f for f in entry.fields if f.kind == "secret"]
    if len(secret_fields) == 1:
        return secret_fields[0]
    if not secret_fields:
        raise NotFoundError("Entry has no secret field")
    raise ValidationError("Field must be specified for this entry")


@dataclass(frozen=True)
class HostKeyPin:
    entry_id: str
    host_key: str
    fingerprint: str
    accepted_at: str
    verified_at: str | None
    pending_host_key: str | None
    pending_fingerprint: str | None
    pending_seen_at: str | None


class HostKeyStore:
    """Per-entry pinned SSH host key with a pending key awaiting owner acceptance."""

    def __init__(self, vault: Vault):
        self._vault = vault

    def _db(self) -> Database:
        return self._vault._require_unlocked()

    def get(self, entry_id: str) -> HostKeyPin | None:
        row = self._db().query_one(
            "SELECT * FROM ssh_host_keys WHERE entry_id = ?", (entry_id,)
        )
        if row is None:
            return None
        return HostKeyPin(
            entry_id=row["entry_id"],
            host_key=row["host_key"],
            fingerprint=row["fingerprint"],
            accepted_at=row["accepted_at"],
            verified_at=row["verified_at"],
            pending_host_key=row["pending_host_key"],
            pending_fingerprint=row["pending_fingerprint"],
            pending_seen_at=row["pending_seen_at"],
        )

    def record_verified(self, entry_id: str, host_key: str, fingerprint: str) -> HostKeyPin:
        """Pin a host key only when none is pinned yet, or refresh the matching pin.

        Atomic: an existing pin is never overwritten by a concurrent Test connection
        presenting a different key. Returns the pin that is actually stored so the
        caller can detect a concurrent first-pin race.
        """
        now = utcnow()
        with self._db().transaction() as conn:
            row = conn.execute(
                "SELECT * FROM ssh_host_keys WHERE entry_id = ?", (entry_id,)
            ).fetchone()
            if row is None:
                conn.execute(
                    "INSERT INTO ssh_host_keys (entry_id, host_key, fingerprint, "
                    "accepted_at, verified_at) VALUES (?, ?, ?, ?, ?)",
                    (entry_id, host_key, fingerprint, now, now),
                )
            elif row["host_key"] == host_key and row["fingerprint"] == fingerprint:
                conn.execute(
                    "UPDATE ssh_host_keys SET verified_at = ? WHERE entry_id = ?",
                    (now, entry_id),
                )
            stored = conn.execute(
                "SELECT * FROM ssh_host_keys WHERE entry_id = ?", (entry_id,)
            ).fetchone()
        assert stored is not None
        return HostKeyPin(
            entry_id=stored["entry_id"],
            host_key=stored["host_key"],
            fingerprint=stored["fingerprint"],
            accepted_at=stored["accepted_at"],
            verified_at=stored["verified_at"],
            pending_host_key=stored["pending_host_key"],
            pending_fingerprint=stored["pending_fingerprint"],
            pending_seen_at=stored["pending_seen_at"],
        )

    def record_pending(self, entry_id: str, host_key: str, fingerprint: str) -> None:
        now = utcnow()
        with self._db().transaction() as conn:
            conn.execute(
                "UPDATE ssh_host_keys SET pending_host_key = ?, pending_fingerprint = ?, "
                "pending_seen_at = ? WHERE entry_id = ? AND host_key != ?",
                (host_key, fingerprint, now, entry_id, host_key),
            )

    def accept_pending(self, entry_id: str) -> HostKeyPin:
        db = self._db()
        with db.transaction() as conn:
            row = conn.execute(
                "SELECT * FROM ssh_host_keys WHERE entry_id = ?", (entry_id,)
            ).fetchone()
            if row is None or not row["pending_host_key"]:
                raise NotFoundError("No pending host key to accept")
            now = utcnow()
            conn.execute(
                "UPDATE ssh_host_keys SET host_key = ?, fingerprint = ?, accepted_at = ?, "
                "verified_at = NULL, pending_host_key = NULL, pending_fingerprint = NULL, "
                "pending_seen_at = NULL WHERE entry_id = ?",
                (row["pending_host_key"], row["pending_fingerprint"], now, entry_id),
            )
        pin = self.get(entry_id)
        assert pin is not None
        return pin

    def touch_verified(self, entry_id: str, expected_host_key: str | None = None) -> bool:
        """Refresh verified_at only if the pin still matches the expected key."""
        with self._db().transaction() as conn:
            if expected_host_key is None:
                cursor = conn.execute(
                    "UPDATE ssh_host_keys SET verified_at = ? WHERE entry_id = ?",
                    (utcnow(), entry_id),
                )
            else:
                cursor = conn.execute(
                    "UPDATE ssh_host_keys SET verified_at = ? "
                    "WHERE entry_id = ? AND host_key = ?",
                    (utcnow(), entry_id, expected_host_key),
                )
            return bool(cursor.rowcount)

    def dump(self) -> dict[str, Any]:
        rows = self._db().query("SELECT * FROM ssh_host_keys")
        return {r["entry_id"]: dict(r) for r in rows}
