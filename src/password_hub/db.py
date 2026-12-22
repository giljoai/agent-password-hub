"""SQLCipher database access and versioned migrations."""

from __future__ import annotations

import contextlib
import errno
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import sqlcipher3

from .errors import DatabaseBusyError, HubError, HubLockedError, VaultDiskError

MIGRATIONS_DIR = Path(__file__).parent / "migrations"
MIGRATION_FILES = (
    "001_initial.sql",
    "002_foundation.sql",
    "003_operations.sql",
    "004_scoped_grants.sql",
    "005_deposit_invalidations.sql",
    "006_owner_discovery.sql",
    "007_token_client.sql",
    "008_token_end.sql",
    "009_approvals.sql",
)
SCHEMA_VERSION = 9

# How long a call waits while another process uses the database, and in which steps.
BUSY_SECONDS = 5.0
BUSY_STEP_SECONDS = 0.02


def now() -> datetime:
    return datetime.now(UTC)


def utcnow() -> str:
    return now().isoformat()


def _main_code(exc: BaseException | None) -> int | None:
    code = getattr(exc, "sqlite_errorcode", None)
    return code & 0xFF if isinstance(code, int) else None


def _is_busy(exc: BaseException) -> bool:
    return _main_code(exc) == int(sqlcipher3.SQLITE_BUSY)


def disk_error(exc: BaseException | None) -> VaultDiskError | None:
    """The clear error if the disk is the reason, else None."""
    if isinstance(exc, VaultDiskError):
        return exc
    code = _main_code(exc)
    if code in (sqlcipher3.SQLITE_IOERR, sqlcipher3.SQLITE_CANTOPEN, sqlcipher3.SQLITE_READONLY):
        return VaultDiskError(full=False)
    no_space = isinstance(exc, OSError) and exc.errno in (errno.ENOSPC, errno.EDQUOT)
    full = no_space or code == sqlcipher3.SQLITE_FULL
    return VaultDiskError(full=True) if full else None


def connect_encrypted(db_path: Path | str, db_key: bytes) -> Any:
    """Open an SQLCipher connection keyed with the raw database key."""
    if len(db_key) != 32:
        raise HubError("Database key must be 32 bytes", code="BAD_KEY")
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlcipher3.connect(str(path), check_same_thread=False)
    conn.row_factory = sqlcipher3.Row
    conn.execute(f"PRAGMA key = \"x'{db_key.hex()}'\"")
    conn.execute("PRAGMA foreign_keys = ON")
    # Deleted values are overwritten in the file, not only marked as free space.
    conn.execute("PRAGMA secure_delete = ON")
    try:
        conn.execute("SELECT count(*) FROM sqlite_master").fetchone()
    except Exception as exc:  # pragma: no cover - defensive
        conn.close()
        if _is_busy(exc):
            raise DatabaseBusyError() from exc
        if (disk := disk_error(exc)) is not None:
            raise disk from exc
        # Only this error means that the key does not fit. An unreadable database
        # says nothing about the key.
        rejected = getattr(exc, "sqlite_errorcode", None) == sqlcipher3.SQLITE_NOTADB
        raise HubError(
            "Failed to open encrypted database",
            code="DB_KEY_REJECTED" if rejected else "DB_OPEN_FAILED",
        ) from exc
    return conn


def _split_sql(sql: str) -> list[str]:
    """Split a migration script into statements.

    Semicolons inside ``CREATE TRIGGER ... BEGIN ... END;`` bodies are not
    statement terminators; the splitter tracks BEGIN/END for trigger blocks and
    the common CASE ... END expressions so trigger migrations load cleanly.
    """
    statements: list[str] = []
    cleaned_lines = [
        ln for ln in sql.splitlines() if not ln.strip().startswith("--")
    ]
    cleaned = "\n".join(cleaned_lines)
    buf: list[str] = []
    in_trigger = False
    depth = 0
    for chunk in _iter_semicolon_parts(cleaned):
        part, terminator = chunk
        text = part.strip()
        if not text:
            if terminator:
                buf.append(";")
            continue
        upper = " ".join(text.upper().split())
        if not in_trigger and upper.startswith("CREATE TRIGGER"):
            in_trigger = True
        if in_trigger:
            depth += _trigger_depth_delta(upper)
        buf.append(text)
        if terminator:
            if in_trigger:
                buf.append(";")
                if depth <= 0:
                    statements.append("\n".join(buf).strip())
                    buf = []
                    in_trigger = False
                    depth = 0
            else:
                statements.append("".join(buf).strip())
                buf = []
    if buf:
        remainder = "".join(buf).strip()
        if remainder:
            statements.append(remainder)
    return [s for s in statements if s]


def _iter_semicolon_parts(sql: str) -> list[tuple[str, bool]]:
    """Yield (text, ended_with_semicolon) chunks; no string literals in migrations."""
    parts: list[tuple[str, bool]] = []
    start = 0
    for index, ch in enumerate(sql):
        if ch == ";":
            parts.append((sql[start:index], True))
            start = index + 1
    tail = sql[start:]
    if tail.strip():
        parts.append((tail, False))
    return parts


def _trigger_depth_delta(upper_text: str) -> int:
    """Count BEGIN/END structural keywords in a trigger fragment."""
    words = upper_text.replace("(", " ").replace(")", " ").replace(",", " ").split()
    depth = 0
    for word in words:
        if word in {"BEGIN", "CASE"}:
            depth += 1
        elif word == "END":
            depth -= 1
    return depth


def run_migrations(conn: Any) -> int:
    """Apply pending SQL migrations transactionally. Returns final schema version."""
    started = False
    try:
        if not conn.in_transaction:
            conn.execute("BEGIN IMMEDIATE")
            started = True
        conn.execute(
            "CREATE TABLE IF NOT EXISTS schema_version "
            "(version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)"
        )
        row = conn.execute("SELECT COALESCE(MAX(version), 0) AS v FROM schema_version").fetchone()
        current = int(row["v"]) if row else 0
        files = [MIGRATIONS_DIR / name for name in MIGRATION_FILES]
        for path in files:
            try:
                version = int(path.stem.split("_", 1)[0])
            except ValueError:
                continue
            if version <= current:
                continue
            sql = path.read_text(encoding="utf-8")
            for stmt in _split_sql(sql):
                conn.execute(stmt)
            conn.execute(
                "INSERT INTO schema_version (version, applied_at) VALUES (?, ?)",
                (version, utcnow()),
            )
            current = version
        if started:
            conn.commit()
        return current
    except Exception:
        if started:
            conn.rollback()
        raise


class _BusyWait:
    """Waits for another process in short steps, so that Lock can end the wait.

    An object of its own, because the connection keeps it as its busy handler.
    """

    def __init__(self) -> None:
        self.closing = False
        self.starting = False  # Database._begin waits by itself
        self.queued = 0.0  # the caller already waited this long for the connection
        self._until = 0.0

    def deadline(self) -> float:
        until = time.monotonic() + BUSY_SECONDS - self.queued
        self.queued = 0.0
        return until

    def again(self, tries: int) -> bool:
        """SQLite asks this whenever the database is busy. False gives up."""
        if self.starting or self.closing:
            return False
        if tries == 0:
            self._until = self.deadline()
        if time.monotonic() >= self._until:
            return False
        time.sleep(BUSY_STEP_SECONDS)
        return True


class Database:
    """Thin wrapper around a keyed SQLCipher connection with lock guarding."""

    def __init__(self, db_path: Path | str, db_key: bytes):
        self.path = Path(db_path)
        self._lock = threading.Condition()  # with an RLock
        self._closed = False
        self._depth = 0  # more than 0 inside another ``use``
        self._wait = _BusyWait()
        self.disk_problem: VaultDiskError | None = None  # until a change is saved again
        self.conn = connect_encrypted(self.path, db_key)
        self.conn.set_busy_handler(self._wait.again)
        try:
            with self.use() as conn:
                self.schema_version = run_migrations(conn)
        except Exception:
            self.close()
            raise

    @contextmanager
    def use(self) -> Iterator[Any]:
        """The connection, for one caller at a time.

        Lock closes the connection, so a request that still holds this object gets the
        normal locked answer. Only a busy database and a disk that is full or fails are
        translated; every other database error stays what it is.
        """
        asked = time.monotonic()
        with self._lock:
            # A change that already began may finish before the connection is closed.
            if self._closed or (self._wait.closing and not self.conn.in_transaction):
                raise HubLockedError()
            if self._depth == 0:
                self._wait.queued = time.monotonic() - asked
            self._depth += 1
            try:
                yield self.conn
            except sqlcipher3.OperationalError as exc:
                if _is_busy(exc):
                    raise (HubLockedError if self._wait.closing else DatabaseBusyError)() from exc
                if (disk := disk_error(exc)) is not None:
                    self.disk_problem = disk
                    raise disk from exc
                raise
            finally:
                self._depth -= 1

    @contextmanager
    def transaction(self) -> Iterator[Any]:
        with self.use():
            started = False
            try:
                if not self.conn.in_transaction:
                    self._begin()
                    started = True
                yield self.conn
                if started:
                    self.conn.commit()
                    self.disk_problem = None
            except Exception:
                if started:
                    self.conn.rollback()
                raise

    def _begin(self) -> None:
        """Start a write. While another process writes, other callers get the connection
        between the tries: they can still read. So never call this inside ``use`` after
        reading something that must not change meanwhile."""
        until = self._wait.deadline()
        while True:
            self._wait.starting = True
            try:
                self.conn.execute("BEGIN IMMEDIATE")
                return
            except sqlcipher3.OperationalError as exc:
                if not _is_busy(exc) or time.monotonic() >= until:
                    raise
            finally:
                self._wait.starting = False
            # For whoever gets the connection now, this caller is not there.
            depth, self._depth = self._depth, 0
            self._lock.wait(BUSY_STEP_SECONDS)
            self._depth = depth
            if self._wait.closing:
                raise HubLockedError()

    def query(self, sql: str, params: tuple[Any, ...] = ()) -> list[Any]:
        with self.use() as conn:
            return list(conn.execute(sql, params).fetchall())

    def query_one(self, sql: str, params: tuple[Any, ...] = ()) -> Any:
        with self.use() as conn:
            return conn.execute(sql, params).fetchone()

    def execute(self, sql: str, params: tuple[Any, ...] = ()) -> Any:
        with self.transaction() as conn:
            return conn.execute(sql, params)

    def close(self) -> None:
        """Whoever waits for another process gives up now."""
        self._wait.closing = True
        with self._lock, contextlib.suppress(Exception):
            self._closed = True
            self.conn.close()

    def dump_tables(self) -> dict[str, list[dict[str, Any]]]:
        tables = [
            "meta",
            "entries",
            "fields",
            "field_versions",
            "agent_tokens",
            "activity",
            "settings",
            "owner_sessions",
            "fetch_links",
            "ssh_host_keys",
            "token_grants",
            "mcp_deposits",
            "retirement_requests",
            "deposit_invalidations",
            "approval_requests",
        ]
        out: dict[str, list[dict[str, Any]]] = {}
        with self.use() as conn:
            for table in tables:
                rows = conn.execute(f"SELECT * FROM {table}").fetchall()
                out[table] = [dict(r) for r in rows]
        return out
