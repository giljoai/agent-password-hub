"""Encrypted single-file backup, verification and restore."""

from __future__ import annotations

import base64
import contextlib
import fcntl
import hashlib
import hmac
import json
import math
import os
import re
import stat
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import crypto
from .db import SCHEMA_VERSION, Database, connect_encrypted, disk_error, run_migrations
from .errors import AuthError, BackupError, RecoveryError, RestoreUnfinishedError, logger
from .keyring import Keyring, keyring_path

FORMAT = "gph-backup"
AUTOMATIC_BACKUP_KEY = "automatic_backup"  # one row in meta, see backup_job.py
FORMAT_VERSION = 1
BACKUP_AAD = b"password-hub-backup-v1"
TABLE_ORDER = [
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
TABLE_MIN_SCHEMA_VERSION: dict[str, int] = {
    "meta": 1,
    "entries": 1,
    "fields": 1,
    "field_versions": 1,
    "agent_tokens": 1,
    "activity": 1,
    "settings": 2,
    "owner_sessions": 2,
    "fetch_links": 2,
    "ssh_host_keys": 3,
    "token_grants": 4,
    "mcp_deposits": 4,
    "retirement_requests": 4,
    "deposit_invalidations": 5,
    "approval_requests": 9,
}
TABLE_COLUMNS: dict[str, set[str]] = {
    "meta": {"key", "value"},
    "entries": {
        "id",
        "name",
        "name_ci",
        "aliases",
        "type",
        "description",
        "usage_notes",
        "environment",
        "allowed_modes",
        "state",
        "revision",
        "created_at",
        "updated_at",
        "last_used_at",
        "last_used_by_token",
        "allowed_token_ids",
    },
    "fields": {"id", "entry_id", "label", "description", "kind", "value", "position"},
    "field_versions": {"id", "field_id", "version", "value", "created_at"},
    "agent_tokens": {
        "id",
        "name",
        "token_hash",
        "entry_limit",
        "created_at",
        "revoked_at",
        "last_used_at",
        "last_used_entry",
        "client_name",
        "expires_at",
    },
    "activity": {
        "id",
        "occurred_at",
        "token_id",
        "token_name",
        "entry_id",
        "entry_name",
        "field",
        "action",
        "outcome",
        "source_address",
    },
    "settings": {
        "id",
        "server_instructions",
        "link_lifetime_seconds",
        "address_binding_enabled",
        "show_owner_only_metadata",
        "limits",
        "updated_at",
    },
    "owner_sessions": {
        "session_id_hash",
        "csrf_token_hash",
        "created_at",
        "last_seen_at",
        "reauth_at",
        "session_epoch",
    },
    "fetch_links": {
        "token_hash",
        "entry_id",
        "field_label",
        "token_id",
        "source_ip",
        "expires_at",
        "used_at",
        "created_at",
    },
    "ssh_host_keys": {
        "entry_id",
        "host_key",
        "fingerprint",
        "accepted_at",
        "verified_at",
        "pending_host_key",
        "pending_fingerprint",
        "pending_seen_at",
    },
    "token_grants": {
        "token_id",
        "scope",
        "granted_at",
        "granted_by",
        "revoked_at",
    },
    "mcp_deposits": {
        "ticket_hash",
        "token_id",
        "source_ip",
        "action",
        "entry_ref",
        "entry_type",
        "fields",
        "metadata",
        "expected_revision",
        "target_field",
        "created_at",
        "expires_at",
        "consumed_at",
        "outcome",
    },
    "retirement_requests": {
        "id",
        "entry_id",
        "entry_name",
        "entry_revision",
        "token_id",
        "token_name",
        "source_ip",
        "reason",
        "status",
        "created_at",
        "decided_at",
        "decided_by",
        "decision_note",
    },
    "deposit_invalidations": {
        "ticket_hash",
        "reason",
        "invalidated_at",
    },
    "approval_requests": {
        "id",
        "fingerprint",
        "tool",
        "entry_id",
        "entry_name",
        "entry_revision",
        "token_id",
        "token_name",
        "source_ip",
        "summary",
        "status",
        "created_at",
        "decided_at",
        "used_at",
        "ended_at",
        "ended_reason",
    },
}
# Columns that came after their table: since which schema version, and the value that a
# migration gives to older rows. An older backup does not have them.
LATER_COLUMNS: dict[str, dict[str, tuple[int, Any]]] = {
    "settings": {"show_owner_only_metadata": (6, 0)},
    "agent_tokens": {"client_name": (7, None), "expires_at": (8, None)},
}
_BYTES_MARKER = "__gph_bytes_b64__"
_RESTORE_LOCK = threading.RLock()
FOLDER_LOCK_SECONDS = 5.0  # a restore waits this long for another process


def _encode_cell(value: Any) -> Any:
    if isinstance(value, bytes):
        return {_BYTES_MARKER: base64.b64encode(value).decode("ascii")}
    return value


def _decode_cell(value: Any) -> Any:
    if isinstance(value, dict):
        if set(value.keys()) != {_BYTES_MARKER}:
            raise BackupError(
                "Backup contains an invalid value encoding", code="BACKUP_CORRUPT"
            )
        encoded = value[_BYTES_MARKER]
        if not isinstance(encoded, str):
            raise BackupError(
                "Backup contains an invalid value encoding", code="BACKUP_CORRUPT"
            )
        try:
            return base64.b64decode(encoded.encode("ascii"), validate=True)
        except Exception as exc:
            raise BackupError(
                "Backup contains an invalid value encoding", code="BACKUP_CORRUPT"
            ) from exc
    if isinstance(value, (bool, list)):
        raise BackupError("Backup contains an invalid value encoding", code="BACKUP_CORRUPT")
    if isinstance(value, float) and not math.isfinite(value):
        raise BackupError("Backup contains an invalid value encoding", code="BACKUP_CORRUPT")
    if value is None or isinstance(value, (int, float, str)):
        return value
    raise BackupError("Backup contains an invalid value encoding", code="BACKUP_CORRUPT")


def _encode_tables(dump: dict[str, list[dict[str, Any]]]) -> dict[str, list[dict[str, Any]]]:
    return {
        table: [{k: _encode_cell(v) for k, v in row.items()} for row in rows]
        for table, rows in dump.items()
    }


def _decode_tables(tables: Any, schema_version: int) -> dict[str, list[dict[str, Any]]]:
    if not isinstance(tables, dict):
        raise BackupError("Backup payload has no tables", code="BACKUP_CORRUPT")
    decoded: dict[str, list[dict[str, Any]]] = {}
    for table, rows in tables.items():
        if table not in TABLE_COLUMNS:
            raise BackupError("Backup contains an unknown table", code="BACKUP_CORRUPT")
        if TABLE_MIN_SCHEMA_VERSION[table] > schema_version:
            raise BackupError(
                "Backup contains a table newer than its schema version", code="BACKUP_CORRUPT"
            )
        if not isinstance(rows, list):
            raise BackupError("Backup table rows are corrupt", code="BACKUP_CORRUPT")
        allowed = TABLE_COLUMNS[table] - {
            column
            for column, (since, _) in LATER_COLUMNS.get(table, {}).items()
            if since > schema_version
        }
        out_rows: list[dict[str, Any]] = []
        for row in rows:
            if not isinstance(row, dict) or not row:
                raise BackupError("Backup contains an invalid row", code="BACKUP_CORRUPT")
            if set(row.keys()) != allowed:
                raise BackupError("Backup contains an invalid column", code="BACKUP_CORRUPT")
            out_rows.append({k: _decode_cell(v) for k, v in row.items()})
        decoded[table] = out_rows
    for table, min_version in TABLE_MIN_SCHEMA_VERSION.items():
        if min_version <= schema_version and table not in decoded:
            raise BackupError("Backup is missing a required table", code="BACKUP_CORRUPT")
    return decoded


def _outer_digest(document: dict[str, Any]) -> str:
    outer = {
        "format": document.get("format"),
        "version": document.get("version"),
        "schema_version": document.get("schema_version"),
        "envelopes": document.get("envelopes"),
    }
    canonical = json.dumps(
        outer,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _validate_envelopes(envelopes: Any) -> None:
    if not isinstance(envelopes, dict) or set(envelopes.keys()) != {"password", "recovery"}:
        raise BackupError("Backup key envelopes are corrupt", code="BACKUP_CORRUPT")
    for name, expected_kdf in (("password", "argon2id"), ("recovery", "hkdf-sha256")):
        envelope = envelopes.get(name)
        if not isinstance(envelope, dict) or set(envelope.keys()) != {"kdf", "salt", "wrapped"}:
            raise BackupError("Backup key envelopes are corrupt", code="BACKUP_CORRUPT")
        kdf = envelope["kdf"]
        salt = envelope["salt"]
        wrapped = envelope["wrapped"]
        if (
            not isinstance(kdf, str)
            or not isinstance(salt, str)
            or not isinstance(wrapped, str)
            or kdf != expected_kdf
        ):
            raise BackupError("Backup key envelopes are corrupt", code="BACKUP_CORRUPT")
        try:
            salt_bytes = base64.b64decode(salt.encode("ascii"), validate=True)
            wrapped_bytes = base64.b64decode(wrapped.encode("ascii"), validate=True)
        except Exception as exc:
            raise BackupError("Backup key envelopes are corrupt", code="BACKUP_CORRUPT") from exc
        if len(salt_bytes) != crypto.SALT_BYTES or len(wrapped_bytes) != (
            crypto.NONCE_BYTES + crypto.DB_KEY_BYTES + 16
        ):
            raise BackupError("Backup key envelopes are corrupt", code="BACKUP_CORRUPT")


def create_backup(db: Database, db_key: bytes, keyring: Keyring) -> bytes:
    dump = db.dump_tables()
    envelopes = keyring.envelopes_dict()
    outer = {
        "format": FORMAT,
        "version": FORMAT_VERSION,
        "schema_version": db.schema_version,
        "envelopes": envelopes,
    }
    payload = {
        "schema_version": db.schema_version,
        "tables": _encode_tables(dump),
        "outer_digest": _outer_digest(outer),
    }
    plaintext = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    ciphertext = crypto.encrypt(db_key, plaintext, BACKUP_AAD)
    document = {
        **outer,
        "payload": base64.b64encode(ciphertext).decode("ascii"),
    }
    return json.dumps(document, indent=2, sort_keys=True).encode("utf-8")


def read_backup_header(data: bytes) -> dict[str, Any]:
    if not isinstance(data, (bytes, bytearray)):
        raise BackupError("Backup file is corrupt or not a backup")
    try:
        doc = json.loads(bytes(data).decode("utf-8"))
    except Exception as exc:
        raise BackupError("Backup file is corrupt or not a backup") from exc
    if not isinstance(doc, dict) or doc.get("format") != FORMAT:
        raise BackupError("Backup file is corrupt or not a backup")
    version = doc.get("version", 0)
    if type(version) is not int:
        raise BackupError("Backup file is corrupt or not a backup")
    if version != FORMAT_VERSION:
        raise BackupError("Unsupported backup version")
    if "envelopes" not in doc or "payload" not in doc:
        raise BackupError("Backup file is missing required sections")
    if not isinstance(doc["envelopes"], dict) or not isinstance(doc["payload"], str):
        raise BackupError("Backup file is corrupt or not a backup")
    return doc


def _unwrap_db_key(
    keyring: Keyring,
    *,
    password: str | None,
    recovery_key: str | None,
) -> bytes:
    if password is not None:
        if not isinstance(password, str):
            raise BackupError("Wrong password for backup", code="BACKUP_WRONG_KEY")
        try:
            db_key = keyring.unwrap_password(password)
        except AuthError as exc:
            raise BackupError("Wrong password for backup", code="BACKUP_WRONG_KEY") from exc
    elif recovery_key is not None:
        if not isinstance(recovery_key, str):
            raise BackupError("Wrong recovery key for backup", code="BACKUP_WRONG_KEY")
        try:
            db_key = keyring.unwrap_recovery(recovery_key)
        except RecoveryError as exc:
            raise BackupError("Wrong recovery key for backup", code="BACKUP_WRONG_KEY") from exc
    else:
        raise BackupError("A password or recovery key is required")
    if not isinstance(db_key, bytes) or len(db_key) != crypto.DB_KEY_BYTES:
        raise BackupError("Backup key envelopes are corrupt", code="BACKUP_CORRUPT")
    return db_key


def _authenticate_backup(
    data: bytes,
    *,
    password: str | None = None,
    recovery_key: str | None = None,
    db_key: bytes | None = None,
) -> tuple[dict[str, Any], Keyring, bytes, int, dict[str, list[dict[str, Any]]], bool]:
    doc = read_backup_header(data)
    envelopes = doc["envelopes"]
    _validate_envelopes(envelopes)
    try:
        keyring = Keyring.from_envelopes(Path("backup.keyring.json"), envelopes)
    except Exception as exc:
        raise BackupError("Backup key envelopes are corrupt", code="BACKUP_CORRUPT") from exc
    if db_key is None:
        db_key = _unwrap_db_key(keyring, password=password, recovery_key=recovery_key)
    try:
        ciphertext = base64.b64decode(doc["payload"].encode("ascii"), validate=True)
        plaintext = crypto.decrypt(db_key, ciphertext, BACKUP_AAD)
        payload = json.loads(plaintext.decode("utf-8"))
    except Exception as exc:
        raise BackupError(
            "Backup payload is corrupt or the key is wrong", code="BACKUP_CORRUPT"
        ) from exc
    if not isinstance(payload, dict):
        raise BackupError("Backup payload is corrupt or the key is wrong", code="BACKUP_CORRUPT")
    payload_schema = payload.get("schema_version")
    if type(payload_schema) is not int or payload_schema < 1:
        raise BackupError("Backup payload is corrupt or the key is wrong", code="BACKUP_CORRUPT")
    outer_schema = doc.get("schema_version")
    if type(outer_schema) is not int or outer_schema != payload_schema:
        raise BackupError("Backup metadata failed authentication", code="BACKUP_CORRUPT")
    outer_authenticated = "outer_digest" in payload
    if outer_authenticated:
        claimed = payload["outer_digest"]
        if not isinstance(claimed, str) or len(claimed) != 64 or not claimed.isascii():
            raise BackupError("Backup metadata failed authentication", code="BACKUP_CORRUPT")
        if not hmac.compare_digest(claimed, _outer_digest(doc)):
            raise BackupError("Backup metadata failed authentication", code="BACKUP_CORRUPT")
    if payload_schema > SCHEMA_VERSION:
        raise BackupError("Backup was written by a newer schema version")
    tables = _decode_tables(payload.get("tables"), payload_schema)
    return doc, keyring, db_key, payload_schema, tables, outer_authenticated


def check_backup(data: bytes, db_key: bytes) -> None:
    """Refuse a backup that does not open completely with the key of this vault."""
    _authenticate_backup(data, db_key=db_key)


def _restore_timestamp() -> str:
    from .db import utcnow

    return utcnow()


def _fsync_dir(directory: Path) -> None:
    try:
        fd = os.open(str(directory), os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def _cleanup_paths(paths: list[Path | None]) -> None:
    for path in paths:
        if path is None:
            continue
        with contextlib.suppress(OSError):
            path.unlink(missing_ok=True)


def _write_temp_json(parent: Path, doc: dict[str, Any], mode: int) -> Path:
    fd, name = tempfile.mkstemp(prefix=".restore-", suffix=".json", dir=str(parent))
    tmp = Path(name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(json.dumps(doc, indent=2, sort_keys=True).encode("utf-8"))
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp, mode)
    except Exception:
        tmp.unlink(missing_ok=True)
        raise
    return tmp


def _dump_rows(conn: Any, table: str) -> list[dict[str, Any]]:
    rows = conn.execute(f"SELECT * FROM {table}").fetchall()
    return [dict(row) for row in rows]


def _canonical_rows(rows: list[dict[str, Any]]) -> list[str]:
    encoded = [
        json.dumps(
            {k: _encode_cell(v) for k, v in row.items()},
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        )
        for row in rows
    ]
    return sorted(encoded)


def _integrity_error() -> BackupError:
    return BackupError("Backup failed integrity verification", code="BACKUP_CORRUPT")


def _expected_staged_tables(
    tables: dict[str, list[dict[str, Any]]], restore_timestamp: str
) -> dict[str, list[dict[str, Any]]]:
    """Compute the exact rows the staged restore transaction must produce."""
    expected = {
        table: [dict(row) for row in tables.get(table, [])] for table in TABLE_ORDER
    }
    expected["owner_sessions"] = []
    expected["fetch_links"] = []
    expected["approval_requests"] = []
    for table, columns in LATER_COLUMNS.items():
        for row in expected[table]:
            for column, (_, value) in columns.items():
                row.setdefault(column, value)
    for row in expected["mcp_deposits"]:
        if row["consumed_at"] is None:
            row["consumed_at"] = restore_timestamp
        if row["outcome"] is None:
            row["outcome"] = "invalidated"
    known_tickets = {row["ticket_hash"] for row in expected["deposit_invalidations"]}
    for row in tables.get("mcp_deposits", []):
        ticket_hash = row["ticket_hash"]
        if ticket_hash not in known_tickets:
            expected["deposit_invalidations"].append(
                {
                    "ticket_hash": ticket_hash,
                    "reason": "restored",
                    "invalidated_at": restore_timestamp,
                }
            )
            known_tickets.add(ticket_hash)
    return expected


def _verify_staged_contents(
    conn: Any, tables: dict[str, list[dict[str, Any]]], restore_timestamp: str
) -> dict[str, int]:
    staged = {table: _dump_rows(conn, table) for table in TABLE_ORDER}
    expected = _expected_staged_tables(tables, restore_timestamp)
    for table in TABLE_ORDER:
        if _canonical_rows(expected[table]) != _canonical_rows(staged[table]):
            raise _integrity_error()
    return {table: len(staged[table]) for table in TABLE_ORDER}


def _verify_database_connection(
    conn: Any,
    tables: dict[str, list[dict[str, Any]]],
    restore_timestamp: str,
) -> dict[str, int]:
    try:
        cipher_rows = conn.execute("PRAGMA cipher_integrity_check").fetchall()
    except Exception as exc:
        raise _integrity_error() from exc
    if cipher_rows:
        raise _integrity_error()
    try:
        integrity_rows = conn.execute("PRAGMA integrity_check").fetchall()
    except Exception as exc:
        raise _integrity_error() from exc
    if len(integrity_rows) != 1 or str(integrity_rows[0][0]).lower() != "ok":
        raise _integrity_error()
    try:
        fk_rows = conn.execute("PRAGMA foreign_key_check").fetchall()
    except Exception as exc:
        raise _integrity_error() from exc
    if fk_rows:
        raise _integrity_error()
    try:
        table_rows = conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table'"
        ).fetchall()
        table_names = {
            str(row[0]) for row in table_rows if not str(row[0]).startswith("sqlite_")
        }
        if table_names != set(TABLE_ORDER) | {"schema_version"}:
            raise _integrity_error()
        version_row = conn.execute(
            "SELECT COALESCE(MAX(version), 0) AS v FROM schema_version"
        ).fetchone()
        if version_row is None or int(version_row["v"]) != SCHEMA_VERSION:
            raise _integrity_error()
    except BackupError:
        raise
    except Exception as exc:
        raise _integrity_error() from exc
    return _verify_staged_contents(conn, tables, restore_timestamp)


def _stage_database(
    temp_db: Path, db_key: bytes, tables: dict[str, list[dict[str, Any]]]
) -> dict[str, int]:
    restore_timestamp = _restore_timestamp()
    try:
        conn = connect_encrypted(temp_db, db_key)
    except Exception as exc:
        raise BackupError(
            "Backup payload is corrupt or the key is wrong", code="BACKUP_CORRUPT"
        ) from exc
    try:
        try:
            run_migrations(conn)
        except Exception as exc:
            raise BackupError(
                "Backup payload is corrupt or inconsistent", code="BACKUP_CORRUPT"
            ) from exc
        try:
            with conn:
                for table in TABLE_ORDER:
                    rows = tables.get(table)
                    if not rows:
                        continue
                    for row in rows:
                        columns = list(row.keys())
                        placeholders = ", ".join("?" for _ in columns)
                        col_sql = ", ".join(columns)
                        conn.execute(
                            f"INSERT INTO {table} ({col_sql}) VALUES ({placeholders})",
                            tuple(row[c] for c in columns),
                        )
                # Restore clears transient owner sessions and one-time fetch links
                # so neither pre-restore cookies nor backed-up session/link rows can
                # revive access against the restored vault.
                conn.execute("DELETE FROM owner_sessions")
                conn.execute("DELETE FROM fetch_links")
                # An owner's Allow from before the backup must not work again.
                conn.execute("DELETE FROM approval_requests")
                # Every ticket present in the backup is permanently invalidated in
                # the same transaction as the restore, including tickets from older
                # builds without the invalidation ledger; history rows stay.
                conn.execute(
                    "INSERT OR IGNORE INTO deposit_invalidations "
                    "(ticket_hash, reason, invalidated_at) "
                    "SELECT ticket_hash, 'restored', ? FROM mcp_deposits",
                    (restore_timestamp,),
                )
                conn.execute(
                    "UPDATE mcp_deposits SET consumed_at = COALESCE(consumed_at, ?), "
                    "outcome = COALESCE(outcome, 'invalidated')",
                    (restore_timestamp,),
                )
        except BackupError:
            raise
        except Exception as exc:
            raise BackupError(
                "Backup payload is corrupt or inconsistent", code="BACKUP_CORRUPT"
            ) from exc
        _verify_database_connection(conn, tables, restore_timestamp)
    finally:
        conn.close()

    # Reopen the staged encrypted file with the key and repeat every integrity and
    # content check against persisted bytes before anything can be swapped.
    try:
        verify_conn = connect_encrypted(temp_db, db_key)
    except Exception as exc:
        raise _integrity_error() from exc
    try:
        row_counts = _verify_database_connection(verify_conn, tables, restore_timestamp)
    finally:
        verify_conn.close()

    try:
        with open(temp_db, "rb+") as handle:
            os.fsync(handle.fileno())
    except OSError as exc:
        raise BackupError(
            "Restore could not be prepared; existing data was left untouched",
            code="BACKUP_FAILED",
        ) from exc
    for suffix in ("-wal", "-shm", "-journal"):
        side = Path(str(temp_db) + suffix)
        if side.exists():
            try:
                side.unlink()
            except OSError as exc:
                raise BackupError(
                    "Restore could not be prepared; existing data was left untouched",
                    code="BACKUP_FAILED",
                ) from exc
    return row_counts


@dataclass
class PreparedRestore:
    target: Path
    kr_path: Path
    temp_db: Path
    kr_tmp: Path
    folder_lock: int | None = None


def verify_backup(
    data: bytes,
    *,
    password: str | None = None,
    recovery_key: str | None = None,
) -> dict[str, Any]:
    """Authenticate, rebuild and integrity-check a backup without touching targets."""
    _doc, _keyring, db_key, schema_version, tables, outer_authenticated = (
        _authenticate_backup(data, password=password, recovery_key=recovery_key)
    )
    try:
        with tempfile.TemporaryDirectory(prefix="gph-backup-verify-") as tmp:
            temp_db = Path(tmp) / "staged.db"
            row_counts = _stage_database(temp_db, db_key, tables)
    except BackupError:
        raise
    except Exception as exc:
        raise BackupError(
            "Backup verification failed", code="BACKUP_FAILED"
        ) from exc
    return {
        "verified": True,
        "outer_metadata_authenticated": outer_authenticated,
        "schema_version": schema_version,
        "tables": row_counts,
    }


def _disk_reason(exc: Exception) -> str:
    """The end of a message, if the disk is the reason. A full one looks like a bad backup."""
    disk = disk_error(exc) or disk_error(exc.__cause__)
    return f". {disk.warning}" if disk else ""


def prepare_restore(
    data: bytes,
    target_db_path: Path | str,
    *,
    password: str | None = None,
    recovery_key: str | None = None,
) -> PreparedRestore:
    """Authenticate and stage a verified restore without changing destination files."""
    target = Path(target_db_path)
    _doc, keyring, db_key, _schema_version, tables, _outer = _authenticate_backup(
        data, password=password, recovery_key=recovery_key
    )
    # A restored vault must not act as the hub that the backup came from in the backup
    # folder of that hub, and it cannot know if the folder here is the right one.
    tables["meta"] = [row for row in tables["meta"] if row["key"] != AUTOMATIC_BACKUP_KEY]
    tables["meta"].append({"key": AUTOMATIC_BACKUP_KEY, "value": '{"restored": true}'})
    temp_db: Path | None = None
    kr_tmp: Path | None = None
    folder_lock: int | None = None
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        try:
            folder_lock = _lock_folder(target.parent, fcntl.LOCK_SH, FOLDER_LOCK_SECONDS)
        except BlockingIOError as exc:
            raise BackupError(
                "Another process works on the folder of the vault, so the restore did not "
                "begin. Nothing was changed. Try again later.",
                code="BACKUP_FAILED",
            ) from exc
        fd, name = tempfile.mkstemp(prefix=".restore-", suffix=".db", dir=str(target.parent))
        os.close(fd)
        temp_db = Path(name)
        temp_db.unlink()
        _stage_database(temp_db, db_key, tables)
        kr_tmp = _write_temp_json(target.parent, keyring.to_dict(), 0o600)
    except Exception as exc:
        _discard_prepared_paths(temp_db, kr_tmp)
        _unlock_folder(folder_lock)
        reason = _disk_reason(exc)
        if isinstance(exc, BackupError) and not reason:
            raise
        raise BackupError(
            f"Restore could not be prepared; existing data was left untouched{reason}",
            code="BACKUP_FAILED",
        ) from exc
    return PreparedRestore(
        target=target,
        kr_path=keyring_path(target),
        temp_db=temp_db,
        kr_tmp=kr_tmp,
        folder_lock=folder_lock,
    )


def _lock_folder(folder: Path, kind: int, wait_seconds: float = 0) -> int | None:
    """Lock the folder itself, also against other processes and containers. The lock ends
    with the process and needs no file. None if the file system cannot lock. If another
    lock is in the way for longer than ``wait_seconds``, BlockingIOError."""
    fd = os.open(folder, os.O_RDONLY)
    until = time.monotonic() + wait_seconds
    while True:
        try:
            fcntl.flock(fd, kind | fcntl.LOCK_NB)
            return fd
        except BlockingIOError:
            if time.monotonic() >= until:
                os.close(fd)
                raise
            time.sleep(0.05)
        except OSError:
            os.close(fd)
            return None


def _unlock_folder(folder_lock: int | None) -> None:
    if folder_lock is not None:
        os.close(folder_lock)


# Every name that a restore makes beside the vault, with the eight characters of mkstemp.
_RESTORE_FILE = re.compile(
    r"\.restore-(?:[a-z0-9_]{8}\.(?:json|db(?:-journal|-wal|-shm)?)|backup-[a-z0-9_]{8}\.bak)"
)


def delete_old_restore_files(target: Path) -> None:
    """At process start: delete what a restore left behind when it was stopped.

    Only beside a complete vault, and only if no restore needs the files: no restore
    record is in the folder, also not one of another vault, and no process holds the lock
    of a running restore. If the lock cannot be taken for any reason, everything stays.
    """
    deleted = 0
    try:
        if not (target.is_file() and keyring_path(target).is_file()):
            return
        try:
            folder_lock = _lock_folder(target.parent, fcntl.LOCK_EX)
        except BlockingIOError:
            return  # a restore is running
        if folder_lock is None:
            return
        try:
            with os.scandir(target.parent) as found:
                items = list(found)
            if any(item.name.endswith(".restore.json") for item in items):
                return
            for item in items:
                if _RESTORE_FILE.fullmatch(item.name) and item.is_file(follow_symlinks=False):
                    os.unlink(item.path)
                    deleted += 1
        finally:
            _unlock_folder(folder_lock)
    except OSError as exc:
        logger.warning("Old files of a stopped restore could not be deleted (%s)",
                       type(exc).__name__)
    if deleted:
        logger.info("Deleted %d old files of a stopped restore.", deleted)


def _discard_prepared_paths(temp_db: Path | None, kr_tmp: Path | None) -> None:
    paths: list[Path | None] = [temp_db, kr_tmp]
    if temp_db is not None:
        paths.extend(Path(str(temp_db) + suffix) for suffix in ("-wal", "-shm", "-journal"))
    _cleanup_paths(paths)


def discard_restore(prepared: PreparedRestore) -> None:
    """End a restore, also one that succeeded. Until then its files are locked."""
    _unlock_folder(prepared.folder_lock)
    prepared.folder_lock = None
    if _restore_journal(prepared.target).exists():
        # Pending create recovery needs the staged inode to identify its links.
        return
    _discard_prepared_paths(prepared.temp_db, prepared.kr_tmp)


def _snapshot_file(source: Path) -> Path:
    fd, name = tempfile.mkstemp(
        prefix=".restore-backup-", suffix=".bak", dir=str(source.parent)
    )
    snapshot = Path(name)
    try:
        with os.fdopen(fd, "wb") as destination, open(source, "rb") as origin:
            while True:
                chunk = origin.read(1024 * 1024)
                if not chunk:
                    break
                destination.write(chunk)
            destination.flush()
            os.fsync(destination.fileno())
        with contextlib.suppress(OSError):
            os.chmod(snapshot, stat.S_IMODE(source.stat().st_mode))
    except Exception:
        _cleanup_paths([snapshot])
        raise
    return snapshot


def _sync_restore_dir(directory: Path) -> None:
    """Durability-critical sync; unlike ordinary cleanup, failure is fatal."""
    fd = os.open(directory, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _restore_journal(target: Path) -> Path:
    return Path(str(target) + ".restore.json")


def restore_pending(target: Path | str) -> bool:
    """True if a restore record is beside the vault. Changes nothing.

    The record also exists for a moment during a normal restore. That one holds the
    lock, so this waits for it and looks again.
    """
    journal = _restore_journal(Path(target))
    if not os.path.lexists(journal):
        return False
    with _RESTORE_LOCK:
        return os.path.lexists(journal)


def _save_restore_journal(target: Path, doc: dict[str, Any], *, create: bool = False) -> None:
    staged = _write_temp_json(target.parent, doc, 0o600)
    try:
        if create:
            # An outstanding transaction must never be overwritten.
            os.link(staged, _restore_journal(target))
        else:
            os.replace(staged, _restore_journal(target))
        _sync_restore_dir(target.parent)
    finally:
        staged.unlink(missing_ok=True)


def _recover_interrupted_restore(target: Path) -> None:
    journal = _restore_journal(target)
    if not journal.exists() and not journal.is_symlink():
        return
    try:
        if journal.is_symlink() or not journal.is_file():
            raise ValueError("Invalid restore journal")
        doc = json.loads(journal.read_bytes())
        originals = [
            target, keyring_path(target),
            *(Path(str(target) + suffix) for suffix in ("-wal", "-shm", "-journal")),
        ]
        if (
            not isinstance(doc, dict)
            or doc.get("version") != 1
            or doc.get("mode") not in ("replace", "create")
            or doc.get("phase") not in ("pending", "committed", "rolled_back")
            or not isinstance(doc.get("snapshots"), dict)
            or set(doc["snapshots"]) != {path.name for path in originals}
            or not isinstance(doc.get("staged"), list)
            or len(doc["staged"]) != 2
        ):
            raise ValueError("Invalid restore journal")

        def local_file(name: object, prefix: str) -> Path:
            if (
                not isinstance(name, str) or not name.startswith(prefix)
                or Path(name).name != name or "/" in name or "\\" in name
            ):
                raise ValueError("Invalid recovery filename")
            path = target.parent / name
            if path.is_symlink() or (path.exists() and not path.is_file()):
                raise ValueError("Invalid recovery file")
            return path

        snapshots: dict[Path, Path] = {}
        for original in originals:
            if original.is_symlink():
                raise ValueError("Invalid restore destination")
            name = doc["snapshots"][original.name]
            if name is not None:
                snapshots[original] = local_file(name, ".restore-backup-")
        staged = [local_file(name, ".restore-") for name in doc["staged"]]
        if doc["phase"] == "pending":
            # Validate the complete rollback set before touching either file.
            if any(not path.is_file() for path in snapshots.values()):
                raise ValueError("Missing recovery snapshot")
            if doc["mode"] == "create":
                if snapshots or any(not path.is_file() for path in staged):
                    raise ValueError("Missing staged recovery file")
                for original, source in zip(originals[:2], staged, strict=True):
                    # Never remove a competing creator's file or sidecars.
                    if original.exists() and original.samefile(source):
                        original.unlink()
            else:
                for original in originals:
                    snapshot = snapshots.get(original)
                    if snapshot is None:
                        original.unlink(missing_ok=True)
                    else:
                        copy = _snapshot_file(snapshot)
                        try:
                            os.replace(copy, original)
                        finally:
                            _cleanup_paths([copy])
            _sync_restore_dir(target.parent)
            doc["phase"] = "rolled_back"
            _save_restore_journal(target, doc)
        # Terminal state is durable before deleting anything needed for recovery.
        for path in [*snapshots.values(), *staged]:
            path.unlink(missing_ok=True)
        _sync_restore_dir(target.parent)
        journal.unlink()
        _sync_restore_dir(target.parent)
    except Exception as exc:
        raise RestoreUnfinishedError() from exc


def recover_interrupted_restore(target: Path | str) -> None:
    """Recover before opening a vault. Cross-process restore requires a stopped hub."""
    with _RESTORE_LOCK:
        _recover_interrupted_restore(Path(target))


def commit_restore(prepared: PreparedRestore, *, allow_replace: bool = True) -> Path:
    with _RESTORE_LOCK:
        recover_interrupted_restore(prepared.target)
        return _commit_restore(prepared, allow_replace=allow_replace)


def _commit_restore(prepared: PreparedRestore, *, allow_replace: bool) -> Path:
    target = prepared.target
    kr_path = prepared.kr_path
    sidecars = [Path(str(target) + suffix) for suffix in ("-wal", "-shm", "-journal")]
    originals = [target, kr_path, *sidecars]
    if any(path.is_symlink() for path in originals):
        raise BackupError("Restore destination must not be a symlink", code="BACKUP_FAILED")
    if not allow_replace and any(path.exists() for path in originals):
        discard_restore(prepared)
        raise BackupError(
            "Refusing to replace existing vault files; explicit confirmation is required.",
            code="CONFIRM_REQUIRED",
        )
    snapshots: dict[Path, Path] = {}
    try:
        for original in originals:
            if allow_replace and original.exists():
                snapshots[original] = _snapshot_file(original)
    except Exception as exc:
        _cleanup_paths(list(snapshots.values()))
        raise BackupError(
            "Restore failed before replacement; existing data was left untouched"
            + _disk_reason(exc),
            code="BACKUP_FAILED",
        ) from exc

    doc: dict[str, Any] = {
        "version": 1,
        "mode": "replace" if allow_replace else "create",
        "phase": "pending",
        "snapshots": {
            path.name: snapshots[path].name if path in snapshots else None
            for path in [target, kr_path, *sidecars]
        },
        "staged": [prepared.temp_db.name, prepared.kr_tmp.name],
    }
    try:
        # Snapshot contents are synced by _snapshot_file; persist their names
        # and both staged files before publishing the recovery record.
        for path in (prepared.temp_db, prepared.kr_tmp):
            with path.open("rb") as handle:
                os.fsync(handle.fileno())
        _sync_restore_dir(target.parent)
        _save_restore_journal(target, doc, create=True)
    except Exception as exc:
        if not _restore_journal(target).exists():
            _cleanup_paths(list(snapshots.values()))
        raise BackupError(
            "Restore failed before replacement; existing data was left untouched"
            + _disk_reason(exc),
            code="BACKUP_FAILED",
        ) from exc

    try:
        if allow_replace:
            for sidecar in sidecars:
                sidecar.unlink(missing_ok=True)
            os.replace(prepared.temp_db, target)
            os.replace(prepared.kr_tmp, kr_path)
        else:
            # Same-directory links are atomic, no-clobber, and leave an inode
            # identity for interrupted-create recovery. Unsupported filesystems
            # fail before installation rather than copying a partial final file.
            os.link(prepared.temp_db, target)
            os.link(prepared.kr_tmp, kr_path)
        _sync_restore_dir(target.parent)
    except BaseException as exc:
        try:
            recover_interrupted_restore(target)
        except BackupError:
            raise BackupError(
                "Restore failed and automatic rollback did not complete; recovery snapshots "
                "were retained beside the target file",
                code="BACKUP_FAILED",
                details={"rollback_complete": False, "snapshots_retained": True},
            ) from None
        if not allow_replace and isinstance(exc, FileExistsError):
            raise BackupError(
                "Refusing to replace existing vault files; explicit confirmation is required.",
                code="CONFIRM_REQUIRED",
            ) from None
        raise BackupError(
            "Restore failed; existing data was left untouched", code="BACKUP_FAILED",
        ) from None

    # A terminal-marker failure can be ambiguous: keep all recovery material,
    # never independently roll back after a potentially durable commit.
    doc["phase"] = "committed"
    try:
        _save_restore_journal(target, doc)
        recover_interrupted_restore(target)
    except Exception as exc:
        raise BackupError(
            "Restore requires recovery on restart; recovery files were retained",
            code="BACKUP_FAILED",
        ) from exc
    return target


def restore_backup(
    data: bytes,
    target_db_path: Path | str,
    *,
    password: str | None = None,
    recovery_key: str | None = None,
    allow_replace: bool = True,
) -> Path:
    """Restore a backup to target_db_path.

    The backup is authenticated, staged into a fresh SQLCipher database, rebuilt
    and reopened for integrity/foreign-key/content verification before any
    destination file is touched. With allow_replace=True (default for explicit
    program callers) existing database, keyring and sidecar files are snapshotted
    before the replace; ordinary swap failures roll them back and report honestly
    when rollback could not complete (retaining snapshots). With
    allow_replace=False the installation is a no-clobber create that refuses and
    preserves any target/keyring pair that appeared meanwhile.
    """
    recover_interrupted_restore(target_db_path)
    prepared = prepare_restore(
        data,
        target_db_path,
        password=password,
        recovery_key=recovery_key,
    )
    try:
        return commit_restore(prepared, allow_replace=allow_replace)
    finally:
        discard_restore(prepared)
