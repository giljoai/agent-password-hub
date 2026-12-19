"""SQLCipher database access and versioned migrations."""

from __future__ import annotations

import contextlib
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import sqlcipher3

from .errors import HubError

MIGRATIONS_DIR = Path(__file__).parent / "migrations"
MIGRATION_FILES = (
    "001_initial.sql",
    "002_foundation.sql",
    "003_operations.sql",
    "004_scoped_grants.sql",
    "005_deposit_invalidations.sql",
    "006_owner_discovery.sql",
    "007_token_client.sql",
)
SCHEMA_VERSION = 7


def utcnow() -> str:
    return datetime.now(UTC).isoformat()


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
    try:
        conn.execute("SELECT count(*) FROM sqlite_master").fetchone()
    except Exception as exc:  # pragma: no cover - defensive
        conn.close()
        raise HubError("Failed to open encrypted database", code="DB_OPEN_FAILED") from exc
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


class Database:
    """Thin wrapper around a keyed SQLCipher connection with lock guarding."""

    def __init__(self, db_path: Path | str, db_key: bytes):
        self.path = Path(db_path)
        self._lock = threading.RLock()
        self.conn = connect_encrypted(self.path, db_key)
        self.schema_version = run_migrations(self.conn)

    @contextmanager
    def transaction(self) -> Iterator[Any]:
        with self._lock:
            started = False
            try:
                if not self.conn.in_transaction:
                    self.conn.execute("BEGIN IMMEDIATE")
                    started = True
                yield self.conn
                if started:
                    self.conn.commit()
            except Exception:
                if started:
                    self.conn.rollback()
                raise

    def query(self, sql: str, params: tuple[Any, ...] = ()) -> list[Any]:
        with self._lock:
            return list(self.conn.execute(sql, params).fetchall())

    def query_one(self, sql: str, params: tuple[Any, ...] = ()) -> Any:
        with self._lock:
            return self.conn.execute(sql, params).fetchone()

    def execute(self, sql: str, params: tuple[Any, ...] = ()) -> Any:
        with self.transaction() as conn:
            return conn.execute(sql, params)

    def close(self) -> None:
        with self._lock, contextlib.suppress(Exception):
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
        ]
        out: dict[str, list[dict[str, Any]]] = {}
        with self._lock:
            for table in tables:
                rows = self.conn.execute(f"SELECT * FROM {table}").fetchall()
                out[table] = [dict(r) for r in rows]
        return out
