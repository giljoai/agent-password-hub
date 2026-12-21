"""Owner website sessions persisted against the vault session epoch."""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import secrets
from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from typing import Any

from .db import Database
from .errors import AuthError, HubError, HubLockedError, ValidationError, VaultDiskError
from .vault import Vault

SESSION_TOKEN_BYTES = 32
CSRF_TOKEN_BYTES = 32
DEFAULT_IDLE_TIMEOUT_SECONDS = 1800
DEFAULT_REAUTH_MAX_AGE_SECONDS = 300


def _hash_secret(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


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
class SessionRecord:
    session_id_hash: str
    created_at: str
    last_seen_at: str
    reauth_at: str
    session_epoch: int


@dataclass(frozen=True)
class SessionCredentials:
    """Raw credentials returned only when a session is created."""

    session_token: str
    csrf_token: str
    record: SessionRecord


@dataclass
class _Known:
    csrf_hash: str
    record: SessionRecord


class SessionService:
    """Create, verify and revoke owner sessions bound to Vault.session_epoch."""

    def __init__(
        self,
        vault: Vault,
        *,
        idle_timeout_seconds: int = DEFAULT_IDLE_TIMEOUT_SECONDS,
        reauth_max_age_seconds: int = DEFAULT_REAUTH_MAX_AGE_SECONDS,
        clock: Callable[[], datetime] | None = None,
    ):
        if isinstance(idle_timeout_seconds, bool) or idle_timeout_seconds <= 0:
            raise ValidationError("Idle timeout must be a positive number of seconds")
        if isinstance(reauth_max_age_seconds, bool) or reauth_max_age_seconds <= 0:
            raise ValidationError("Re-auth age must be a positive number of seconds")
        self._vault = vault
        self.idle_timeout_seconds = idle_timeout_seconds
        self.reauth_max_age_seconds = reauth_max_age_seconds
        self._clock = clock or _utc_now
        # Every session that can be valid: an open of the vault ends all earlier ones, so
        # each was made here. One that is missing here is over, also if its row is not
        # deleted yet. The last use is newer than in the row if the disk could not take it.
        self._known: dict[str, _Known] = {}

    def _db(self) -> Database:
        return self._vault._require_unlocked()

    def _now(self) -> datetime:
        return self._clock()

    def _row_to_record(self, row: Any) -> SessionRecord:
        return SessionRecord(
            session_id_hash=row["session_id_hash"],
            created_at=row["created_at"],
            last_seen_at=row["last_seen_at"],
            reauth_at=row["reauth_at"],
            session_epoch=int(row["session_epoch"]),
        )

    def sign_in(self, password: str) -> SessionCredentials:
        """Check the password and create the session, both on the same vault object.

        If a restore replaces the vault in between, this one is locked for good.
        """
        return self.create(session_epoch=self._vault.unlock(password))

    def create(
        self,
        *,
        session_epoch: int | None = None,
        csrf_token: str | None = None,
    ) -> SessionCredentials:
        db = self._db()
        epoch = self._vault.session_epoch if session_epoch is None else session_epoch
        raw_session = secrets.token_urlsafe(SESSION_TOKEN_BYTES)
        raw_csrf = csrf_token or secrets.token_urlsafe(CSRF_TOKEN_BYTES)
        if not isinstance(raw_csrf, str) or not raw_csrf:
            raise ValidationError("CSRF token must not be empty")
        now = _iso(self._now())
        with db.transaction() as conn:
            conn.execute(
                "INSERT INTO owner_sessions (session_id_hash, csrf_token_hash, created_at, "
                "last_seen_at, reauth_at, session_epoch) VALUES (?, ?, ?, ?, ?, ?)",
                (_hash_secret(raw_session), _hash_secret(raw_csrf), now, now, now, epoch),
            )
        record = SessionRecord(
            session_id_hash=_hash_secret(raw_session),
            created_at=now,
            last_seen_at=now,
            reauth_at=now,
            session_epoch=epoch,
        )
        for key, known in list(self._known.items()):
            if known.record.session_epoch != self._vault.session_epoch:
                self._known.pop(key, None)
        self._known[record.session_id_hash] = _Known(_hash_secret(raw_csrf), record)
        return SessionCredentials(
            session_token=raw_session, csrf_token=raw_csrf, record=record
        )

    def recall(self, session_token: str | None, csrf_token: str | None = None) -> None:
        """Check a session, and the CSRF token if given, without the database.

        For Lock and the sign-in page, which must answer at once while the database is
        busy. Raises like ``verify``.
        """
        self._db()
        known = self._known.get(_hash_secret(session_token or ""))
        if known is None:
            raise AuthError("Invalid session")
        idle = self._now() - _parse_iso(known.record.last_seen_at)
        if known.record.session_epoch != self._vault.session_epoch or idle > timedelta(
            seconds=self.idle_timeout_seconds
        ):
            raise AuthError("Session expired")
        if csrf_token is not None and not hmac.compare_digest(
            known.csrf_hash, _hash_secret(csrf_token)
        ):
            raise HubError("CSRF check failed", code="CSRF_FAILED")

    def bind(self, record: SessionRecord) -> None:
        """Whatever this request does from here on belongs to this session. After Lock,
        recovery, restore or logout it is refused, also if it waited and the owner signed
        in again meanwhile."""
        key = record.session_id_hash
        self._vault.belong_to_session(record.session_epoch, lambda: key not in self._known)

    def _remember(self, record: SessionRecord) -> None:
        if (known := self._known.get(record.session_id_hash)) is not None:
            known.record = record  # never adds one, so a session that ended stays away

    def verify(self, session_token: str, *, touch: bool = True) -> SessionRecord:
        """Verify a session token; raise AuthError when invalid or expired.

        A session from another epoch is never valid: unlock, lock and recovery bump
        the vault epoch.
        """
        if not isinstance(session_token, str) or not session_token:
            raise AuthError("Invalid session")
        db = self._db()
        token_hash = _hash_secret(session_token)
        known = self._known.get(token_hash)
        if known is None:
            raise AuthError("Invalid session")  # and a stranger never uses the database
        row = db.query_one(
            "SELECT * FROM owner_sessions WHERE session_id_hash = ?", (token_hash,)
        )
        if row is None:
            self._known.pop(token_hash, None)
            raise AuthError("Invalid session")
        if int(row["session_epoch"]) != self._vault.session_epoch:
            # Only this one: a sign-in that a recovery overtook must not end the
            # sessions that started after it.
            self._end(token_hash)
            raise AuthError("Session expired")
        now = self._now()
        last_seen = _parse_iso(known.record.last_seen_at)
        if now - last_seen > timedelta(seconds=self.idle_timeout_seconds):
            self._end(token_hash)
            raise AuthError("Session expired")
        if touch:
            now_iso = _iso(now)
            # On a full disk, memory has the last use. The owner can still read the page.
            with contextlib.suppress(VaultDiskError), db.transaction() as conn:
                conn.execute(
                    "UPDATE owner_sessions SET last_seen_at = ? WHERE session_id_hash = ?",
                    (now_iso, token_hash),
                )
            touched = replace(self._row_to_record(row), last_seen_at=now_iso)
            self._remember(touched)
            return touched
        return self._row_to_record(row)

    def delete(self, session_token: str) -> None:
        if not isinstance(session_token, str) or not session_token:
            return
        token_hash = _hash_secret(session_token)
        # A full disk cannot keep it alive: a session that memory does not know is over,
        # and the next open deletes its row.
        with contextlib.suppress(VaultDiskError):
            self._delete_hash(token_hash)
        self._known.pop(token_hash, None)

    def _end(self, token_hash: str) -> None:
        """Refuse a session that is over, also if its row cannot be deleted now."""
        self._known.pop(token_hash, None)
        with contextlib.suppress(VaultDiskError, HubLockedError):
            self._delete_hash(token_hash)

    def _delete_hash(self, token_hash: str) -> None:
        db = self._db()
        with db.transaction() as conn:
            conn.execute(
                "DELETE FROM owner_sessions WHERE session_id_hash = ?", (token_hash,)
            )
        self._known.pop(token_hash, None)

    def invalidate_all(self) -> int:
        db = self._db()
        with db.transaction() as conn:
            cur = conn.execute("DELETE FROM owner_sessions")
        self._known.clear()
        return int(cur.rowcount)

    def invalidate_stale(self) -> int:
        db = self._db()
        with db.transaction() as conn:
            cur = conn.execute(
                "DELETE FROM owner_sessions WHERE session_epoch != ?",
                (self._vault.session_epoch,),
            )
            return int(cur.rowcount)

    def mark_reauthenticated(self, session_token: str) -> SessionRecord:
        """Record a fresh owner authentication and refresh last-seen."""
        record = self.verify(session_token, touch=False)
        db = self._db()
        now_iso = _iso(self._now())
        with db.transaction() as conn:
            conn.execute(
                "UPDATE owner_sessions SET reauth_at = ?, last_seen_at = ? "
                "WHERE session_id_hash = ?",
                (now_iso, now_iso, record.session_id_hash),
            )
        confirmed = replace(record, last_seen_at=now_iso, reauth_at=now_iso)
        self._remember(confirmed)
        return confirmed

    def requires_reauth(
        self, session_token: str, *, max_age_seconds: int | None = None
    ) -> bool:
        """Return True when the session has not re-authenticated recently enough."""
        record = self.verify(session_token, touch=False)
        max_age = (
            self.reauth_max_age_seconds if max_age_seconds is None else max_age_seconds
        )
        if isinstance(max_age, bool) or max_age < 0:
            raise ValidationError("Re-auth age must be a non-negative number of seconds")
        return self._now() - _parse_iso(record.reauth_at) > timedelta(seconds=max_age)

    def verify_csrf(self, session_token: str, csrf_token: str) -> bool:
        """Constant-time CSRF check against the session's stored CSRF hash."""
        if not isinstance(csrf_token, str) or not csrf_token:
            return False
        try:
            record = self.verify(session_token, touch=False)
        except AuthError:
            return False
        db = self._db()
        row = db.query_one(
            "SELECT csrf_token_hash FROM owner_sessions WHERE session_id_hash = ?",
            (record.session_id_hash,),
        )
        if row is None:
            return False
        expected = str(row["csrf_token_hash"])
        return hmac.compare_digest(expected, _hash_secret(csrf_token))

    def purge_expired(self) -> int:
        db = self._db()
        now = self._now()
        rows = db.query(
            "SELECT session_id_hash, last_seen_at, session_epoch FROM owner_sessions"
        )
        expired = [
            r["session_id_hash"]
            for r in rows
            if now - _parse_iso(r["last_seen_at"]) > timedelta(seconds=self.idle_timeout_seconds)
            or int(r["session_epoch"]) != self._vault.session_epoch
        ]
        if not expired:
            return 0
        with db.transaction() as conn:
            for session_id_hash in expired:
                conn.execute(
                    "DELETE FROM owner_sessions WHERE session_id_hash = ?",
                    (session_id_hash,),
                )
        return len(expired)
