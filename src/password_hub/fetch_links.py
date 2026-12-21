"""One-time fetch links: hashed at rest, single use, binding and rate limits."""

from __future__ import annotations

import hashlib
import secrets
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from .activity import ActivityLog
from .db import Database
from .errors import LinkGoneError, NotFoundError, TokenError, ValidationError
from .settings import SettingsService, validate_link_lifetime
from .tokens import decision_from_rows, live_token
from .vault import Vault

LINK_TOKEN_BYTES = 32
STALE_LINK_GRACE_SECONDS = 3600


def _hash_link(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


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


@dataclass(frozen=True)
class IssuedLink:
    token: str
    expires_at: str
    lifetime_seconds: int
    path: str


@dataclass(frozen=True)
class Redemption:
    value: str | bytes
    entry_id: str
    field_label: str
    token_id: str
    expires_at: str


class RateLimiter:
    """In-memory sliding-window limiter, used per link and per source IP."""

    def __init__(self, *, clock: Callable[[], float] | None = None):
        self._clock = clock or time.monotonic
        self._events: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    def allow(self, key: str, *, max_events: int, window_seconds: float) -> bool:
        if isinstance(max_events, bool) or max_events < 0:
            raise ValidationError("Rate limit must be a non-negative integer")
        if isinstance(window_seconds, bool) or window_seconds <= 0:
            raise ValidationError("Rate limit window must be positive")
        if max_events == 0:
            return True
        now = float(self._clock())
        cutoff = now - window_seconds
        with self._lock:
            bucket = self._events.setdefault(key, [])
            bucket[:] = [ts for ts in bucket if ts > cutoff]
            if len(bucket) >= max_events:
                return False
            bucket.append(now)
            return True

    def remaining(self, key: str, *, max_events: int, window_seconds: float) -> int:
        """How many more events ``key`` may have in the window now. Changes nothing."""
        cutoff = float(self._clock()) - window_seconds
        with self._lock:
            used = sum(1 for ts in self._events.get(key, []) if ts > cutoff)
        return max(0, max_events - used)

    def reset(self, key: str | None = None) -> None:
        with self._lock:
            if key is None:
                self._events.clear()
            else:
                self._events.pop(key, None)


class _Refusal(Exception):
    def __init__(self, reason: str, row: Any | None = None):
        super().__init__(reason)
        self.reason = reason
        self.row = row


class FetchLinkService:
    """Issue and redeem short-lived one-time links that return a field value."""

    def __init__(
        self,
        vault: Vault,
        *,
        settings: SettingsService | None = None,
        rate_limiter: RateLimiter | None = None,
        clock: Callable[[], datetime] | None = None,
    ):
        self._vault = vault
        self._settings = settings or SettingsService(vault)
        self.rate_limiter = rate_limiter or RateLimiter()
        self._clock = clock or _utc_now

    def _db(self) -> Database:
        return self._vault._require_unlocked()

    def _now(self) -> datetime:
        return self._clock()

    def _token_name(self, db: Database, token_id: str) -> str | None:
        row = db.query_one("SELECT name FROM agent_tokens WHERE id = ?", (token_id,))
        return str(row["name"]) if row else None

    def _record(
        self,
        db: Database,
        action: str,
        outcome: str,
        *,
        token_id: str | None = None,
        entry_id: str | None = None,
        entry_name: str | None = None,
        field: str | None = None,
        source_address: str | None = None,
    ) -> None:
        token_name = self._token_name(db, token_id) if token_id else None
        ActivityLog(db).record(
            action,
            outcome,
            token_id=token_id,
            token_name=token_name,
            entry_id=entry_id,
            entry_name=entry_name,
            field=field,
            source_address=source_address,
        )

    def _limits(self) -> tuple[int, int]:
        limits = self._settings.get_limits()
        per_link = int(limits.get("fetch_per_link_per_minute", 5))
        per_ip = int(limits.get("fetch_per_ip_per_minute", 60))
        return per_link, per_ip

    def issue(
        self,
        *,
        entry_id: str,
        field_label: str,
        token_id: str,
        source_ip: str | None = None,
        lifetime_seconds: int | None = None,
    ) -> IssuedLink:
        """Create a one-time link for one entry field. The raw token is returned once."""
        if not isinstance(entry_id, str) or not entry_id:
            raise ValidationError("Entry id is required")
        if not isinstance(field_label, str) or not field_label:
            raise ValidationError("Field label is required")
        if not isinstance(token_id, str) or not token_id:
            raise ValidationError("Agent token id is required")
        if source_ip is not None and not isinstance(source_ip, str):
            raise ValidationError("Source IP must be text")
        if source_ip == "":
            source_ip = None

        entry = self._vault.get_entry(entry_id, reveal_secrets=False)
        if entry.state != "active":
            raise NotFoundError("Entry not found")
        if "fetch" not in entry.allowed_modes:
            raise ValidationError("Fetch mode is not enabled for this entry")
        if not any(f.label == field_label for f in entry.fields):
            raise NotFoundError("Field not found")

        if self._settings.is_address_binding_enabled() and not source_ip:
            raise ValidationError("Source IP is required when address binding is enabled")

        lifetime = (
            self._settings.get_link_lifetime_seconds()
            if lifetime_seconds is None
            else validate_link_lifetime(lifetime_seconds)
        )
        now = self._now()
        expires = now + timedelta(seconds=lifetime)
        raw_token = secrets.token_urlsafe(LINK_TOKEN_BYTES)
        token_hash = _hash_link(raw_token)
        created_at = _iso(now)
        expires_at = _iso(expires)

        db = self._db()
        with db.transaction() as conn:
            token = live_token(conn, token_id)
            entry_row = conn.execute(
                "SELECT * FROM entries WHERE id = ?", (entry.id,)
            ).fetchone()
            if entry_row is None:
                raise NotFoundError("Entry not found")
            if not decision_from_rows(conn, token, entry_row).fetch:
                raise NotFoundError("Entry not found")
            conn.execute(
                "INSERT INTO fetch_links (token_hash, entry_id, field_label, token_id, "
                "source_ip, expires_at, used_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    token_hash,
                    entry.id,
                    field_label,
                    token_id,
                    source_ip,
                    expires_at,
                    None,
                    created_at,
                ),
            )
            # In the same transaction: after an error there is no link.
            self._record(
                db,
                "link_issued",
                "ok",
                token_id=token_id,
                entry_id=entry.id,
                entry_name=entry.name,
                field=field_label,
                source_address=source_ip,
            )
        return IssuedLink(
            token=raw_token,
            expires_at=expires_at,
            lifetime_seconds=lifetime,
            path=f"/t/{raw_token}",
        )

    def redeem(self, raw_token: str, *, source_ip: str | None = None) -> Redemption:
        """Atomically consume a link and return the stored field value.

        Every refusal raises the same LinkGoneError (HTTP 410 shape) and records
        a warning in the activity log without storing any value.
        """
        if not isinstance(raw_token, str) or not raw_token:
            db = self._db()
            self._record(db, "link_refused", "warning", source_address=source_ip)
            raise LinkGoneError()
        token_hash = _hash_link(raw_token)
        db = self._db()
        per_link, per_ip = self._limits()
        ip_key = f"ip:{source_ip or 'unknown'}"
        link_key = f"link:{token_hash}"
        if not self.rate_limiter.allow(ip_key, max_events=per_ip, window_seconds=60):
            self._record(db, "link_refused", "warning", source_address=source_ip)
            raise LinkGoneError()
        if not self.rate_limiter.allow(link_key, max_events=per_link, window_seconds=60):
            row = db.query_one(
                "SELECT * FROM fetch_links WHERE token_hash = ?", (token_hash,)
            )
            self._record_refusal(db, row, source_ip)
            raise LinkGoneError()

        now = self._now()
        try:
            with db.transaction() as conn:
                row = conn.execute(
                    "SELECT * FROM fetch_links WHERE token_hash = ?", (token_hash,)
                ).fetchone()
                if row is None:
                    raise _Refusal("unknown")
                if row["used_at"] is not None:
                    raise _Refusal("used", row)
                if _parse_iso(row["expires_at"]) <= now:
                    raise _Refusal("expired", row)
                if self._settings.is_address_binding_enabled() and (
                    not source_ip or row["source_ip"] != source_ip
                ):
                    raise _Refusal("wrong_address", row)
                # Re-check live token + reciprocal scope + fetch mode from fresh
                # metadata rows BEFORE reading any decrypted field value, so a
                # revoked or out-of-scope token never pulls a secret into memory.
                entry_row = conn.execute(
                    "SELECT * FROM entries WHERE id = ?", (row["entry_id"],)
                ).fetchone()
                if entry_row is None or entry_row["state"] != "active":
                    raise _Refusal("entry_unavailable", row)
                try:
                    token = live_token(conn, row["token_id"])
                except TokenError:
                    raise _Refusal("token_refused", row) from None
                if not decision_from_rows(conn, token, entry_row).fetch:
                    raise _Refusal("scope_removed", row)
                try:
                    entry = self._vault.get_entry(row["entry_id"], reveal_secrets=True)
                except NotFoundError:
                    raise _Refusal("entry_unavailable", row) from None
                if entry.state != "active":
                    raise _Refusal("entry_unavailable", row)
                field_match = next(
                    (f for f in entry.fields if f.label == row["field_label"]), None
                )
                if field_match is None or field_match.value is None:
                    raise _Refusal("field_unavailable", row)
                value = field_match.value
                cur = conn.execute(
                    "UPDATE fetch_links SET used_at = ? WHERE token_hash = ? AND used_at IS NULL",
                    (_iso(now), token_hash),
                )
                if cur.rowcount != 1:
                    raise _Refusal("used", row)
                redemption = Redemption(
                    value=value,
                    entry_id=row["entry_id"],
                    field_label=row["field_label"],
                    token_id=row["token_id"],
                    expires_at=row["expires_at"],
                )
                # In the same transaction: after an error the link is still unused.
                self._record(
                    db,
                    "link_redeemed",
                    "ok",
                    token_id=redemption.token_id,
                    entry_id=redemption.entry_id,
                    entry_name=entry.name,
                    field=redemption.field_label,
                    source_address=source_ip,
                )
        except _Refusal as refusal:
            if refusal.row is None:
                self._record(db, "link_refused", "warning", source_address=source_ip)
            else:
                self._record_refusal(db, refusal.row, source_ip)
            if refusal.reason == "token_refused" and refusal.row is not None:
                self._vault.note_ended_token(refusal.row["token_id"], source_ip)
            raise LinkGoneError() from None
        return redemption

    def _record_refusal(self, db: Database, row: Any | None, source_ip: str | None) -> None:
        if row is None:
            self._record(db, "link_refused", "warning", source_address=source_ip)
            return
        self._record(
            db,
            "link_refused",
            "warning",
            token_id=row["token_id"],
            entry_id=row["entry_id"],
            field=row["field_label"],
            source_address=source_ip,
        )

    def purge_stale(self) -> int:
        """Delete expired or used link records past a short audit grace period."""
        now = self._now()
        cutoff = _iso(now - timedelta(seconds=STALE_LINK_GRACE_SECONDS))
        db = self._db()
        with db.transaction() as conn:
            cur = conn.execute(
                "DELETE FROM fetch_links WHERE expires_at < ? OR "
                "(used_at IS NOT NULL AND used_at < ?)",
                (cutoff, cutoff),
            )
            return int(cur.rowcount)
