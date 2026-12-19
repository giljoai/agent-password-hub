"""Owner website sessions persisted against the vault session epoch."""

from __future__ import annotations

import hashlib
import hmac
import secrets
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from .db import Database
from .errors import AuthError, ValidationError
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
        return SessionCredentials(
            session_token=raw_session, csrf_token=raw_csrf, record=record
        )

    def verify(self, session_token: str, *, touch: bool = True) -> SessionRecord:
        """Verify a session token; raise AuthError when invalid or expired.

        An epoch mismatch invalidates every stored session, because unlock, lock
        and recovery bump the vault epoch.
        """
        if not isinstance(session_token, str) or not session_token:
            raise AuthError("Invalid session")
        db = self._db()
        token_hash = _hash_secret(session_token)
        row = db.query_one(
            "SELECT * FROM owner_sessions WHERE session_id_hash = ?", (token_hash,)
        )
        if row is None:
            raise AuthError("Invalid session")
        if int(row["session_epoch"]) != self._vault.session_epoch:
            self.invalidate_all()
            raise AuthError("Session expired")
        now = self._now()
        last_seen = _parse_iso(row["last_seen_at"])
        if now - last_seen > timedelta(seconds=self.idle_timeout_seconds):
            self._delete_hash(token_hash)
            raise AuthError("Session expired")
        if touch:
            now_iso = _iso(now)
            with db.transaction() as conn:
                conn.execute(
                    "UPDATE owner_sessions SET last_seen_at = ? WHERE session_id_hash = ?",
                    (now_iso, token_hash),
                )
            return SessionRecord(
                session_id_hash=token_hash,
                created_at=row["created_at"],
                last_seen_at=now_iso,
                reauth_at=row["reauth_at"],
                session_epoch=int(row["session_epoch"]),
            )
        return self._row_to_record(row)

    def delete(self, session_token: str) -> None:
        if not isinstance(session_token, str) or not session_token:
            return
        self._delete_hash(_hash_secret(session_token))

    def _delete_hash(self, token_hash: str) -> None:
        db = self._db()
        with db.transaction() as conn:
            conn.execute(
                "DELETE FROM owner_sessions WHERE session_id_hash = ?", (token_hash,)
            )

    def invalidate_all(self) -> int:
        db = self._db()
        with db.transaction() as conn:
            cur = conn.execute("DELETE FROM owner_sessions")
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
        return SessionRecord(
            session_id_hash=record.session_id_hash,
            created_at=record.created_at,
            last_seen_at=now_iso,
            reauth_at=now_iso,
            session_epoch=record.session_epoch,
        )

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
