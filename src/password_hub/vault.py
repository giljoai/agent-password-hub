"""Vault facade: lifecycle (lock/unlock/recovery), entries, search, tokens, import, backup."""

from __future__ import annotations

import contextlib
import os
import re
import stat
import threading
from collections.abc import Callable, Iterator
from contextvars import ContextVar
from pathlib import Path
from typing import Any

from . import crypto
from .activity import ActivityLog
from .backup import _RESTORE_LOCK, recover_interrupted_restore, restore_pending
from .backup import create_backup as _create_backup
from .backup import restore_backup as _restore_backup
from .db import Database, disk_error
from .entries import EntryStore
from .errors import (
    AuthError,
    DatabaseMissingError,
    HubError,
    HubLockedError,
    NotFoundError,
    RecoveryError,
    RestoreUnfinishedError,
    TokenEndedError,
    ValidationError,
    VaultDiskError,
    logger,
)
from .importer import apply_import, preview, scan_directory, scan_paths
from .keyring import Keyring, _atomic_write, keyring_path, read_key_file, write_key_file
from .models import ActivityEvent, AgentToken, Entry, ImportProposal, ImportResult
from .search import SearchIndex
from .tokens import TokenStore, insecure_mcp_enabled, live_token

# Rows in meta. The other path names a key file that a move still has to delete.
KEY_FILE_ENABLED = "key_file_enabled"
KEY_FILE_PATH = "key_file_path"
KEY_FILE_OTHER_PATH = "key_file_other_path"

# Lock order, always from top to bottom, never the other way:
# 1. owner_api._RESTORE_REQUEST: one restore request at a time
# 2. backup._RESTORE_LOCK: whoever replaces vault files (restore, setup, recovery,
#    password change)
#    or _KEY_FILE_LOCK: whoever changes a key file. Nobody holds both.
# 3. Vault._state_lock: opening, locking and replacing keys
# 4. Database._lock: the one connection
# A key-file folder can hang for ever, so only _KEY_FILE_LOCK is held while using it. It
# belongs to the process, not to a vault: a change that hangs can outlive a restore.
_KEY_FILE_LOCK = threading.RLock()
_STARTUP_PATH_LOCK = threading.Lock()  # only for is_startup_path
KEY_FILE_WAIT_SECONDS = 5.0  # a change waits this long for the one before it
KEY_FILE_CLEANUP_SECONDS = 0.5  # opening the vault, and Settings, wait this long for a slow folder


# The vault, its session epoch and "did the session end?", from when the owner of this
# request was checked. Threads of the request see it too. Every step asks
# Vault._require_unlocked, so nothing that waited can work in a state that came later.
_CHECKED_IN: ContextVar[tuple[Vault, int, Callable[[], bool]] | None] = ContextVar(
    "checked_in", default=None
)


@contextlib.contextmanager
def for_any_session() -> Iterator[None]:
    """For the record of an action that already ran: it counts also after Lock."""
    before = _CHECKED_IN.set(None)
    try:
        yield
    finally:
        _CHECKED_IN.reset(before)


@contextlib.contextmanager
def changing_key_file(result: str = "The startup setting was not changed.") -> Iterator[None]:
    """One key-file change at a time. One that hangs must not collect waiting threads."""
    if not _KEY_FILE_LOCK.acquire(timeout=KEY_FILE_WAIT_SECONDS):
        raise ValidationError(
            "Another change of the key file is still running. Its folder may not answer. "
            f"{result}"
        )
    try:
        yield
    finally:
        _KEY_FILE_LOCK.release()


def same_key_file_path(first: Path | str, second: Path | str) -> bool:
    """Compare key-file locations without following a link at the file itself."""
    a, b = Path(first), Path(second)
    if a == b:
        return True  # without touching the folder, which can hang
    return a.name == b.name and os.path.realpath(a.parent) == os.path.realpath(b.parent)


def is_startup_path(saved: str, startup: Path) -> bool:
    """For Settings: False if the folder does not answer soon. One thread at most then
    waits for it, however often the page is opened."""
    if saved == str(startup):
        return True
    same = False

    def look() -> None:
        nonlocal same
        if _STARTUP_PATH_LOCK.acquire(timeout=KEY_FILE_CLEANUP_SECONDS):
            try:
                with contextlib.suppress(OSError, ValueError):
                    same = same_key_file_path(saved, startup)
            finally:
                _STARTUP_PATH_LOCK.release()

    thread = threading.Thread(target=look, name="key-file-path", daemon=True)
    thread.start()
    thread.join(KEY_FILE_CLEANUP_SECONDS)
    return same


def _same_file(first: Path | str, second: Path | str | None) -> bool:
    """The same location, also when one folder is mounted twice."""
    if second is None:
        return False
    if same_key_file_path(first, second):
        return True
    with contextlib.suppress(OSError):
        return os.path.samefile(first, second)
    return False


def _make_file(path: Path, mode: int) -> None:
    """Make an empty file. Fails if anything is at the path."""
    os.close(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, mode))


@contextlib.contextmanager
def _only_logged(what: str) -> Iterator[None]:
    """For the activity record of a change that is already saved outside the database."""
    try:
        yield
    except Exception as exc:
        logger.warning(
            "%s is complete, but it is missing in the activity log (%s)",
            what,
            exc.code if isinstance(exc, HubError) else type(exc).__name__,
        )


def _holds_other_data(path: Path) -> bool:
    """True for a file with content that is not a key file, such as the vault itself."""
    if not path.is_file():
        return False
    with path.open("rb") as handle:
        data = handle.read(4097)
    return bool(data) and re.fullmatch(rb"\s*[0-9a-fA-F]{64}\s*", data) is None


def _is_something_else(path: Path) -> bool:
    """True for anything at the path that is not a normal file. A link is not followed."""
    try:
        return not stat.S_ISREG(os.lstat(path).st_mode)
    except (FileNotFoundError, NotADirectoryError):
        return False


def _delete_key_file(path: Path, db_key: bytes) -> None:
    """Delete a key file (64 hex characters) or an empty file. Anything else stays."""
    _delete_unfinished_writes(path.parent, db_key)
    if not _is_something_else(path) and not _holds_other_data(path):
        path.unlink(missing_ok=True)


def _delete_unfinished_writes(folder: Path, db_key: bytes) -> None:
    """Delete temporary copies of this key that a hard stop during a write left behind."""
    found: list[Path] = []
    with contextlib.suppress(OSError):
        found.extend(folder.glob(".tmp-*"))
    for path in found:
        with contextlib.suppress(OSError):
            if _is_something_else(path) or path.stat().st_size != 2 * len(db_key):
                continue
            if path.read_bytes() == db_key.hex().encode("ascii"):
                path.unlink()


def _clean_key_folders(paths: list[str], db_key: bytes) -> None:
    """After an open. In its own thread, because a folder that hangs must not stop it.

    A change that runs now cleans up itself, and one of its files would look unfinished.
    """

    def clean() -> None:
        if _KEY_FILE_LOCK.acquire(blocking=False):
            try:
                for path in paths:
                    _delete_unfinished_writes(Path(path).parent, db_key)
            finally:
                _KEY_FILE_LOCK.release()

    if paths:
        thread = threading.Thread(target=clean, name="key-file-cleanup", daemon=True)
        thread.start()
        thread.join(KEY_FILE_CLEANUP_SECONDS)


class _Before:
    """What was at a path before the hub wrote a key file there."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.data = path.read_bytes() if path.is_file() else None
        self.mode = stat.S_IMODE(path.stat().st_mode) if self.data is not None else 0

    def put_back(self, db_key: bytes) -> bool:
        """Undo the write. False if the new key file is still there."""
        try:
            if self.data is None:
                self.path.unlink(missing_ok=True)
            else:
                _atomic_write(self.path, self.data, mode=self.mode)
            return True
        except OSError:
            # A file that already held this vault's key is the owner's own.
            if (self.data or b"").strip().lower() == db_key.hex().encode("ascii"):
                return True
            with contextlib.suppress(OSError):
                self.path.unlink(missing_ok=True)
            return not os.path.lexists(self.path)


class Vault:
    def __init__(self, db_path: Path | str):
        self.db_path = Path(db_path)
        self._deposit_limiter: Any = None
        # Called after every open and password change: a backup may be due now.
        self.wake_backups: Callable[[], None] = lambda: None
        self._db: Database | None = None
        self._db_key: bytes | None = None
        self._keyring: Keyring | None = None
        self.locked = True
        self.session_epoch = 0
        # Opening, locking and recovery exclude each other. Lock has to work at once, so
        # never hold this during a password hash, for the key file or, while the vault
        # is open, for a change in the database.
        self._state_lock = threading.RLock()
        self._retired = False
        self._key_file_offs = 0  # how often the owner turned the key file off
        self.entries = EntryStoreProxy(self)
        self.tokens = TokenStoreProxy(self)
        self.activity = ActivityProxy(self)
        self.search = SearchProxy(self)
        # Files that block the vault must not stop the process. Every later attempt
        # to open, create, recover or restore asks again and is refused.
        with contextlib.suppress(RestoreUnfinishedError, DatabaseMissingError):
            self.check_files()

    @property
    def maintenance(self) -> Any:
        from .maintenance import MaintenanceService

        return MaintenanceService(self, limiter=self._deposit_limiter)

    # ---- lifecycle -------------------------------------------------------
    def check_files(self) -> None:
        """Repair an interrupted restore, and refuse if files still block the vault.

        Only while locked: a repair replaces the files of the vault.
        """
        if self.locked:
            recover_interrupted_restore(self.db_path)
        if (blocked := self.blocked_by) is not None:
            raise blocked

    @property
    def blocked_by(self) -> HubError | None:
        """Why a vault can be neither opened nor created here. Never starts a repair."""
        if self.locked:
            if restore_pending(self.db_path):
                return RestoreUnfinishedError()
            if not self.db_path.exists() and os.path.lexists(keyring_path(self.db_path)):
                return DatabaseMissingError()
        return None

    @property
    def disk_warning(self) -> str:
        """Why the last change could not be saved, or an empty text. For the signed-in owner."""
        db = self._db
        return db.disk_problem.warning if db is not None and db.disk_problem else ""

    @property
    def first_run(self) -> bool:
        """True only if nothing of an earlier vault is here. An open vault is never new,
        also if its file vanished."""
        return self.locked and not self.db_path.exists() and self.blocked_by is None

    @classmethod
    def create(cls, db_path: Path | str, password: str) -> tuple[Vault, str]:
        if not password:
            raise ValidationError("Password must not be empty")
        vault = cls(db_path)
        # A restore to the same place has to wait, or it finds the finished vault.
        with _RESTORE_LOCK:
            vault.check_files()
            if vault.db_path.exists():
                raise ValidationError("A database already exists at this path")
            db_key = crypto.random_db_key()
            recovery_key = crypto.generate_recovery_key()
            keyring = Keyring.new(db_path, db_key, password, recovery_key)
            vault.db_path.parent.mkdir(parents=True, exist_ok=True)
            made: list[Path] = []
            try:
                _make_file(keyring.path, 0o600)
                made.append(keyring.path)
                keyring.save()
                _make_file(vault.db_path, 0o644)
                made.append(vault.db_path)
                vault._keyring = keyring
                vault._db_key = db_key
                vault._db = Database(vault.db_path, db_key)
                vault.locked = False
                vault.session_epoch = 1
                vault._get_activity().record("unlock", "ok", source_address="setup")
            except Exception as exc:
                # Nobody has seen the recovery key. Take back the files made here, or
                # they would block the next setup. Never touch any other file.
                vault.lock()
                for path in made:
                    path.unlink(missing_ok=True)
                if isinstance(exc, FileExistsError):
                    raise ValidationError("A vault appeared at this path meanwhile") from exc
                if isinstance(exc, OSError):
                    raise (disk_error(exc) or VaultDiskError(full=False)) from exc
                raise
        return vault, recovery_key

    def _require_unlocked(self) -> Database:
        db = self._db  # Lock can clear it between a check and the return
        if self.locked or db is None:
            raise HubLockedError()
        # After reading self._db: if Lock comes later, that connection is closed.
        if (checked := _CHECKED_IN.get()) is not None:
            vault, epoch, ended = checked
            if vault is not self or epoch != self.session_epoch or ended():
                raise HubLockedError("The session ended after this request began; sign in again")
        return db

    def belong_to_session(self, epoch: int, ended: Callable[[], bool]) -> None:
        """See SessionService.bind."""
        _CHECKED_IN.set((self, epoch, ended))

    def _get_keys(self) -> tuple[Keyring, bytes]:
        with self._state_lock:
            self._require_unlocked()
            assert self._keyring is not None and self._db_key is not None
            return self._keyring, self._db_key

    def _is_current(self, keyring: Keyring) -> bool:
        """False if a password change, recovery or restore replaced these keys.

        Argon2 takes time, so check this again under the state lock after a hash.
        """
        return not self._retired and Keyring.load(self.db_path).to_dict() == keyring.to_dict()

    def _get_entries(self) -> EntryStore:
        return EntryStore(self._require_unlocked())

    def _get_tokens(self) -> TokenStore:
        return TokenStore(self._require_unlocked())

    def _get_activity(self) -> ActivityLog:
        return ActivityLog(self._require_unlocked())

    def unlock(self, password: str) -> int:
        """Verify the owner password and open the vault if it is locked.

        The password is always checked, also when the vault is already open: another
        request may have opened it after the caller looked. A correct password on an
        open vault changes nothing. Returns the session epoch in which the password
        was valid; a session made for it ends with the next lock or recovery.
        """
        self.check_files()
        if not self.db_path.exists():
            # Also for an open vault: nothing can be saved without the file.
            if os.path.lexists(keyring_path(self.db_path)):
                raise DatabaseMissingError()
            raise AuthError("Vault does not exist")
        keyring = Keyring.load(self.db_path)
        db_key = keyring.unwrap_password(password)
        db = Database(self.db_path, db_key) if self.locked else None
        return self._finish_unlock(keyring, db_key, db, "password")

    def verify_password(self, password: str) -> None:
        """Check the owner password on an open vault. Never opens a locked one."""
        self._require_unlocked()
        keyring = Keyring.load(self.db_path)
        keyring.unwrap_password(password)
        with self._state_lock:
            self._require_unlocked()
            if not self._is_current(keyring):
                raise AuthError("Incorrect password")

    def _finish_unlock(
        self, keyring: Keyring, db_key: bytes, db: Database | None, source_address: str
    ) -> int:
        """Last step of every open and every sign-in, after the key is verified.

        The session epoch restarts with the process, so it cannot tell an owner
        session of an earlier process from a current one. Opening therefore ends
        all stored owner sessions. If that fails, the vault stays locked. If another
        request opened the vault first, this one changes nothing.
        """
        with self._state_lock:
            opened = False
            try:
                if self._retired:
                    raise HubLockedError("The vault was replaced; sign in again")
                if not self._is_current(keyring):
                    # A recovery replaced the password after it was verified.
                    raise AuthError("Incorrect password")
                if not self.locked:
                    return self.session_epoch
                if db is None:
                    raise HubLockedError("The vault was locked at the same moment; sign in again")
                with db.transaction() as conn:
                    conn.execute("DELETE FROM owner_sessions")
                    ActivityLog(db).record("unlock", "ok", source_address=source_address)
                    key_files = self._read_key_file_setting(db)
                opened = True
            finally:
                if db is not None and not opened:
                    db.close()
            self._keyring = keyring
            self._db_key = db_key
            self._db = db
            self.session_epoch += 1
            self.locked = False
            self.wake_backups()
            epoch = self.session_epoch
        named = [key_files[name] for name in (KEY_FILE_PATH, KEY_FILE_OTHER_PATH)
                 if name in key_files]
        _clean_key_folders(named, db_key)
        return epoch

    def unlock_with_key_file(self, key_file: Path | str) -> None:
        """Open the vault at process start with the key file the owner enabled.

        The opt-in setting is stored inside the encrypted vault, so it can only be
        checked after the key fits. While it is off, a key file never unlocks.
        """
        if not self.locked:
            return
        self.check_files()
        if not self.db_path.exists():
            raise AuthError("Vault does not exist")
        keyring = Keyring.load(self.db_path)
        db_key = read_key_file(key_file)
        try:
            db = Database(self.db_path, db_key)
        except HubError as exc:
            if exc.code != "DB_KEY_REJECTED":
                raise
            raise AuthError("Key file does not unlock this vault", code="KEY_FILE_WRONG") from exc
        try:
            row = db.query_one("SELECT value FROM meta WHERE key = 'key_file_enabled'")
            if row is None or row["value"] != "1":
                raise AuthError("Key-file opening is turned off", code="KEY_FILE_OFF")
        except Exception:
            db.close()
            raise
        self._finish_unlock(keyring, db_key, db, "automatic start (key file)")

    def lock(self) -> None:
        with self._state_lock:
            if self._db is not None:
                self._db.close()
            self._db = None
            self._db_key = None
            self._keyring = None
            self.locked = True
            self.session_epoch += 1

    def retire(self) -> None:
        """Lock for good: another Vault object takes over this database."""
        with self._state_lock:
            self._retired = True
            self.lock()

    def export_key_file(self, path: Path | str) -> Path:
        """Opt-in unattended unlock key file, written with mode 0600."""
        self._require_unlocked()
        assert self._db_key is not None
        return write_key_file(path, self._db_key)

    def change_password(self, old_password: str, new_password: str) -> None:
        keyring, db_key = self._get_keys()
        if not new_password:
            raise ValidationError("New password must not be empty")
        # Verify old password against the envelope before changing.
        if keyring.unwrap_password(old_password) != db_key:
            raise AuthError("Incorrect password")
        changed = keyring.rewrapped(db_key, new_password)
        with _RESTORE_LOCK, self._state_lock:
            self._require_unlocked()
            if not self._is_current(keyring):
                # Saving now would bring back the keys that a recovery or restore replaced.
                raise AuthError("Incorrect password")
            try:
                changed.save()
            except OSError as exc:
                raise HubError(
                    "The hub could not save the new password. Nothing was changed: the old "
                    "password still works. Check the free disk space and try again.",
                    code="KEYS_NOT_SAVED",
                ) from exc
            self._keyring = changed
        self.wake_backups()
        with _only_logged("The password change"):
            self._get_activity().record("unlock", "password_changed")

    def recover(self, recovery_key: str, new_password: str) -> str:
        """Set a new password and a new recovery key. Always leaves the vault locked.

        Both key envelopes are written in a single atomic keyring save. Before the
        save, a failure changes nothing. After it the old recovery key is worthless,
        so nothing may keep the new one from the owner: a failed activity record is
        only logged.
        """
        if not new_password:
            raise ValidationError("New password must not be empty")
        self.check_files()
        if not self.db_path.exists():
            raise AuthError("Vault does not exist")
        keyring = Keyring.load(self.db_path)
        db_key = keyring.unwrap_recovery(recovery_key)
        new_recovery_key = crypto.generate_recovery_key()
        recovered = keyring.rewrapped(db_key, new_password, new_recovery_key)
        with _RESTORE_LOCK:
            self.check_files()
            with self._state_lock:
                if not self._is_current(keyring):
                    raise RecoveryError(
                        "The keys of this vault changed at the same moment. Try again."
                    )
                try:
                    recovered.save()
                except OSError as exc:
                    raise HubError(
                        "The hub could not save the new keys. Nothing was changed: the old "
                        "password and the old recovery key still work. Check the free disk "
                        "space and try again.",
                        code="KEYS_NOT_SAVED",
                    ) from exc
                self.lock()
            # Not under the state lock: Lock must not wait for a busy database.
            with _only_logged("The recovery"):
                self._record_recovery(db_key)
        return new_recovery_key

    def _record_recovery(self, db_key: bytes) -> None:
        db = Database(self.db_path, db_key)
        try:
            ActivityLog(db).record(
                "recovery", "ok", source_address=f"epoch:{self.session_epoch}"
            )
        finally:
            db.close()

    def set_key_file_enabled(
        self,
        enabled: bool,
        path: Path | str | None = None,
        *,
        check: Callable[[Path], None] = lambda path: None,
    ) -> Path | None:
        """Opt-in opening at process start, persisted in meta; writes or removes the key file.

        ``check`` can refuse a path. It may use the folder. If Lock, a recovery or a
        restore comes in the middle, this connection is closed. Nothing more is saved
        then, so a new file is taken back like after any failure.
        """
        if not enabled:
            self._turn_off_key_file()
            return None
        if path is None:
            raise ValidationError("A key-file path is required to turn on automatic opening")
        offs = self._key_file_offs
        with changing_key_file():
            check(Path(path))
            db, db_key = self._open_database()
            return self._turn_on_key_file(db, db_key, offs, Path(path))

    def _open_database(self) -> tuple[Database, bytes]:
        with self._state_lock:
            db, db_key = self._require_unlocked(), self._db_key
        assert db_key is not None
        return db, db_key

    def key_file_setting(self) -> dict[str, str]:
        return self._read_key_file_setting(self._require_unlocked())

    @staticmethod
    def _read_key_file_setting(db: Database) -> dict[str, str]:
        rows = db.query(
            "SELECT key, value FROM meta WHERE key IN (?, ?, ?)",
            (KEY_FILE_ENABLED, KEY_FILE_PATH, KEY_FILE_OTHER_PATH),
        )
        return {str(row["key"]): str(row["value"]) for row in rows}

    @staticmethod
    def _save_key_file_setting(db: Database, setting: dict[str, str]) -> None:
        with db.transaction() as conn:
            conn.execute(
                "DELETE FROM meta WHERE key IN (?, ?, ?)",
                (KEY_FILE_ENABLED, KEY_FILE_PATH, KEY_FILE_OTHER_PATH),
            )
            for key, value in setting.items():
                conn.execute("INSERT INTO meta (key, value) VALUES (?, ?)", (key, value))

    def _turn_on_key_file(
        self, db: Database, db_key: bytes, offs: int, path: Path
    ) -> Path:
        """Record the path, write the file, turn it on, then delete the earlier file.

        The vault names every path before a key file can be there, and until it is
        gone. So after a hard stop at any point, Settings shows each file and the next
        save finishes the work. A failure puts back the file and the setting. What
        cannot be put back is named in the message. If the owner turns it off while this
        change hangs, it stays off.
        """
        saved = self._read_key_file_setting(db)
        unchanged = "The startup setting was not changed."

        def save(setting: dict[str, str], *, last_step: bool = False) -> None:
            with db.transaction():
                if self._key_file_offs != offs:
                    if last_step:
                        raise ValidationError("Automatic opening was turned off meanwhile")
                    setting = {k: v for k, v in setting.items() if k != KEY_FILE_ENABLED}
                self._save_key_file_setting(db, setting)

        try:
            if _is_something_else(path):
                raise ValidationError(
                    f"{path} is not a normal file. The hub does not write a key file over a "
                    "link, folder, pipe, socket or device. Choose another path. "
                    f"{unchanged}"
                )
            if _holds_other_data(path):
                raise ValidationError(
                    f"{path} already holds something else. The hub does not replace it with "
                    f"a key file. Choose another path. {unchanged}"
                )
            before = _Before(path)
        except (OSError, ValueError) as exc:
            if os.path.lexists(path):
                raise ValidationError(
                    f"The hub cannot read the file that is already at {path}. Delete it or "
                    f"choose another path. {unchanged}"
                ) from exc
            raise self._cannot_write(path) from exc

        earlier, other = saved.get(KEY_FILE_PATH), saved.get(KEY_FILE_OTHER_PATH)

        def cannot_delete(left: str) -> str:
            return (
                f"The hub could not delete the earlier key file at {left}. That file can "
                f"still open the vault. Delete it yourself, then save again. {unchanged}"
            )

        if other and not _same_file(other, path) and not _same_file(other, earlier):
            # An earlier move stopped before it deleted this file.
            try:
                _delete_key_file(Path(other), db_key)
            except OSError as exc:
                raise ValidationError(cannot_delete(other)) from exc

        named = {key: saved[key] for key in (KEY_FILE_ENABLED, KEY_FILE_PATH) if key in saved}
        if not earlier:
            named[KEY_FILE_PATH] = str(path)
        elif not same_key_file_path(earlier, path):
            named[KEY_FILE_OTHER_PATH] = str(path)

        def put_back_setting() -> None:
            if named == saved:
                return
            # If this fails, the vault names a path without a new key file. That is safe.
            with contextlib.suppress(Exception):
                save(saved)

        def undo() -> str:
            if before.put_back(db_key):
                put_back_setting()
                return ""
            return (
                f" The hub also could not remove the new key file at {path}. That file can "
                "open the vault. Delete it yourself."
            )

        cannot_save = f"The hub could not save the change in the vault. {unchanged}"
        if named != saved:
            try:
                save(named)
            except Exception as exc:
                raise ValidationError(cannot_save) from exc
        _delete_unfinished_writes(path.parent, db_key)
        try:
            write_key_file(path, db_key)
        except (OSError, ValueError) as exc:
            # A network share can report an error although the file is there. Then the vault
            # has to go on naming it.
            if not os.path.lexists(path):
                put_back_setting()
            raise self._cannot_write(path) from exc
        setting = {KEY_FILE_ENABLED: "1", KEY_FILE_PATH: str(path)}
        moved_from = earlier if earlier and not _same_file(earlier, path) else None
        still_there = {KEY_FILE_OTHER_PATH: moved_from} if moved_from else {}
        try:
            save({**setting, **still_there}, last_step=True)
        except Exception as exc:
            raise ValidationError(cannot_save + undo()) from exc
        if moved_from is None:
            return path

        try:
            # A key file left at the earlier path would still open the vault.
            _delete_key_file(Path(moved_from), db_key)
        except OSError as exc:
            try:
                save(named)
            except Exception:
                # The new setting stays, so the new file has to stay too.
                raise ValidationError(
                    f"The key file is now at {path}, but the hub could not delete the earlier "
                    f"key file at {moved_from}. That file can still open the vault. Delete it "
                    "yourself."
                ) from exc
            raise ValidationError(cannot_delete(moved_from) + undo()) from exc
        # If this fails, Settings names a path without a file until the next save.
        with contextlib.suppress(Exception):
            save(setting)
        return path

    @staticmethod
    def _cannot_write(path: Path) -> ValidationError:
        return ValidationError(
            f"The hub could not write the key file at {path}. Choose a file in a folder that "
            "the hub can write to. The startup setting was not changed."
        )

    def _turn_off_key_file(self) -> None:
        """Turn it off first, also while another change hangs, so that no file opens the
        vault by itself any more. Then delete the files, or say which ones are left."""
        db, db_key = self._open_database()
        with db.use():
            with db.transaction() as conn:
                conn.execute("DELETE FROM meta WHERE key = ?", (KEY_FILE_ENABLED,))
            self._key_file_offs += 1  # only now: on a full disk it is still on
        paths = list(self._read_key_file_setting(db).values())
        where = " and ".join(paths) or "the path of that change"
        with changing_key_file(
            f"Automatic opening is off, but a key file can still be at {where}. Anyone who "
            "gets that file and the vault data can open the vault. Save again later."
        ):
            named = self._read_key_file_setting(db)
            left = []
            for path in named.values():
                try:
                    _delete_key_file(Path(path), db_key)
                except OSError:
                    left.append(path)
            if left:
                # The saved paths stay, so saving again tries the delete again.
                raise ValidationError(
                    "Automatic opening is off, but the hub could not delete the key file at "
                    f"{' and '.join(left)}. Anyone who gets that file and the vault data can "
                    "still open the vault. Delete the file yourself, then save again."
                )
            # If this fails, Settings names a path without a file until the next save.
            if named:
                with contextlib.suppress(Exception):
                    self._save_key_file_setting(db, {})

    @contextlib.contextmanager
    def change(self) -> Iterator[None]:
        """One transaction for a change and its activity record.

        If any part fails, nothing is saved, so "try again" is always true. Read what
        the caller needs in here too: a read after the commit can fail.
        """
        with self._require_unlocked().transaction():
            yield

    # ---- entry operations ------------------------------------------------
    def create_entry(self, **kwargs: Any) -> Entry:
        with self.change():
            entry = self._get_entries().create(**kwargs)
            self._record_entry("entry_created", entry)
        return entry

    def update_entry(self, entry_id: str, **kwargs: Any) -> Entry:
        with self.change():
            entry = self._get_entries().update(entry_id, **kwargs)
            self._record_entry("entry_updated", entry)
        return entry

    def _record_entry(self, action: str, entry: Entry, *, field: str | None = None) -> None:
        self._get_activity().record(
            action, "ok", entry_id=entry.id, entry_name=entry.name, field=field
        )

    def get_entry(self, entry_id: str, *, reveal_secrets: bool = False) -> Entry:
        self._require_unlocked()
        return self._get_entries().get(entry_id, reveal_secrets=reveal_secrets)

    def get_entry_by_name(self, name: str, *, reveal_secrets: bool = False) -> Entry:
        self._require_unlocked()
        return self._get_entries().get_by_name(name, reveal_secrets=reveal_secrets)

    def list_entries(self, *, include_retired: bool = False) -> list[Entry]:
        self._require_unlocked()
        return self._get_entries().list_entries(include_retired=include_retired)

    def retire_entry(self, entry_id: str, *, expected_revision: int) -> Entry:
        with self.change():
            entry = self._get_entries().retire(entry_id, expected_revision=expected_revision)
            self._record_entry("entry_retired", entry)
        return entry

    def reactivate_entry(self, entry_id: str, *, expected_revision: int) -> Entry:
        with self.change():
            entry = self._get_entries().reactivate(entry_id, expected_revision=expected_revision)
            self._record_entry("entry_updated", entry)
        return entry

    def delete_entry(self, entry_id: str, *, expected_revision: int, confirm_name: str) -> Entry:
        """Delete a retired entry for good. The activity record keeps its name."""
        with self.change():
            entry = self._get_entries().delete(
                entry_id, expected_revision=expected_revision, confirm_name=confirm_name
            )
            self._record_entry("entry_deleted", entry)
        # Rebuild the file, so older copies of the rows leave the free space too.
        # The delete is already saved; if this fails, for example on a full disk, it stays saved.
        with contextlib.suppress(HubError, OSError), self._require_unlocked().use() as conn:
            conn.execute("VACUUM")
        return entry

    def restore_version(
        self, entry_id: str, *, field_label: str, version: int, expected_revision: int
    ) -> Entry:
        with self.change():
            entry = self._get_entries().restore_version(
                entry_id,
                field_label=field_label,
                version=version,
                expected_revision=expected_revision,
            )
            self._record_entry("version_restored", entry, field=field_label)
        return entry

    def search_entries(self, query: str, *, limit: int = 50) -> list[Entry]:
        db = self._require_unlocked()
        return SearchIndex(db).search(query, limit=limit)

    # ---- agent-facing (token-scoped) operations -------------------------
    def _authenticate_agent(
        self, raw_token: str | None, source_address: str | None = None
    ) -> AgentToken:
        if insecure_mcp_enabled() and not raw_token:
            self._require_unlocked()
            return self._get_tokens().ensure_anonymous()
        try:
            return self._get_tokens().authenticate(raw_token or "")
        except TokenEndedError as exc:
            self.note_ended_token(exc.token_id, source_address)
            raise

    def note_ended_token(self, token_id: str, source_address: str | None = None) -> None:
        """Record that an ended token was refused, at most once an hour for each token.

        Does nothing if the token did not end. The refusal never depends on this record.
        """
        with _only_logged("The refusal of an ended token"):
            db = self._require_unlocked()
            with db.use() as conn:
                try:
                    live_token(conn, token_id)
                except TokenEndedError:
                    activity = ActivityLog(db)
                    if activity.refused_ended_token_lately(token_id):
                        return
                    with db.transaction():
                        # Another call can have recorded it while this one waited.
                        if not activity.refused_ended_token_lately(token_id):
                            activity.record(
                                "token_expired",
                                "denied",
                                token_id=token_id,
                                token_name=self._get_tokens().get(token_id).name,
                                source_address=source_address,
                            )
                except HubError:
                    pass  # unknown or revoked: refused for another reason

    def authenticate_token(self, raw_token: str) -> AgentToken:
        return self._authenticate_agent(raw_token)

    def create_token(
        self,
        name: str,
        *,
        entry_scope: str | None = None,
        entry_limit: list[str] | None = None,
        grants: list[str] | None = None,
        client_name: str | None = None,
        expires_in_days: int | None = None,
    ) -> tuple[AgentToken, str]:
        with self.change():
            token, raw = self._get_tokens().create(
                name, entry_scope=entry_scope, entry_limit=entry_limit, grants=grants,
                client_name=client_name, expires_in_days=expires_in_days,
            )
            self._get_activity().record(
                "token_created",
                "ok",
                token_id=token.id,
                token_name=token.name,
            )
            for scope, enabled in sorted(token.grants.items()):
                if enabled:
                    self._get_activity().record(
                        "grant_updated",
                        "ok",
                        token_id=token.id,
                        token_name=token.name,
                        field=scope,
                    )
        return token, raw

    def get_token(self, token_id: str) -> AgentToken:
        self._require_unlocked()
        return self._get_tokens().get(token_id)

    def set_token_grants(
        self, token_id: str, grants: dict[str, bool], *, granted_by: str = "owner"
    ) -> AgentToken:
        from .grants import GrantService

        with self.change():
            updated_grants = GrantService(self._require_unlocked()).set_grants(
                token_id, grants, granted_by=granted_by
            )
            token_name = self._get_tokens().get(token_id).name
            for scope, enabled in sorted(updated_grants.items()):
                if scope in grants:
                    self._get_activity().record(
                        "grant_updated",
                        "ok" if enabled else "revoked",
                        token_id=token_id,
                        token_name=token_name,
                        field=scope,
                    )
            return self.get_token(token_id)

    def list_tokens(self) -> list[AgentToken]:
        self._require_unlocked()
        return self._get_tokens().list()

    def revoke_token(self, token_id: str) -> AgentToken:
        with self.change():
            token = self._get_tokens().revoke(token_id)
            self._get_activity().record(
                "token_revoked", "ok", token_id=token.id, token_name=token.name
            )
        return token

    def rename_token(self, token_id: str, name: str) -> AgentToken:
        with self.change():
            old_name = self._get_tokens().get(token_id).name
            token = self._get_tokens().rename(token_id, name)
            self._get_activity().record(
                "token_renamed", "ok", token_id=token.id, token_name=token.name, field=old_name
            )
        return token

    def set_token_entries(
        self, token_id: str, *, entry_scope: str | None, entry_limit: list[str] | None
    ) -> AgentToken:
        """Change which entries the token can use: all active ones, or a list."""
        with self.change():
            token = self._get_tokens().set_entries(
                token_id, entry_scope=entry_scope, entry_limit=entry_limit
            )
            self._get_activity().record(
                "token_entries_changed",
                "ok",
                token_id=token.id,
                token_name=token.name,
                field="all active entries"
                if token.entry_limit is None
                else f"{len(token.entry_limit)} selected",
            )
        return token

    def set_token_end(self, token_id: str, expires_in_days: int | None) -> AgentToken:
        """End the token after this many days from now, or never."""
        with self.change():
            token = self._get_tokens().set_end(token_id, expires_in_days)
            self._get_activity().record(
                "token_end_changed",
                "ok",
                token_id=token.id,
                token_name=token.name,
                field=f"{expires_in_days} days" if expires_in_days else "never",
            )
        return token

    def record_token_use(self, token_id: str, *, entry_id: str | None = None) -> None:
        self._get_tokens().record_use(token_id, entry_id=entry_id)

    def _check_token_entry(self, token: AgentToken, entry: Entry, action: str) -> None:
        if not self._get_tokens().can_access_entry(token, entry):
            self._get_activity().record(
                action,
                "denied",
                token_id=token.id,
                token_name=token.name,
                entry_id=entry.id,
                entry_name=entry.name,
            )
            raise NotFoundError("Entry not found")

    def agent_search(
        self, raw_token: str, query: str, *, source_address: str | None = None
    ) -> list[Entry]:
        db = self._require_unlocked()
        tokens = self._get_tokens()
        with db.use():  # nobody can revoke the token between the check and the search
            token = self._authenticate_agent(raw_token, source_address)
            # Metadata only; filter by token entry limits and never include secret values.
            visible = [
                entry
                for entry in SearchIndex(db).search(query)
                if tokens.can_access_entry(token, entry)
            ]
        self._get_activity().record(
            "search",
            "ok",
            token_id=token.id,
            token_name=token.name,
            source_address=source_address,
        )
        tokens.record_use(token.id)
        return visible

    def agent_get_entry(
        self, raw_token: str, entry_ref: str, *, source_address: str | None = None
    ) -> Entry:
        store = self._get_entries()
        with self._require_unlocked().use():  # as in agent_search
            token = self._authenticate_agent(raw_token, source_address)
            try:
                entry = store.get(entry_ref, reveal_secrets=False)
            except NotFoundError:
                entry = store.get_by_name(entry_ref, reveal_secrets=False)
        if entry.state != "active":
            raise NotFoundError("Entry not found")
        self._check_token_entry(token, entry, "get")
        self._get_activity().record(
            "get",
            "ok",
            token_id=token.id,
            token_name=token.name,
            entry_id=entry.id,
            entry_name=entry.name,
            source_address=source_address,
        )
        self._get_tokens().record_use(token.id, entry_id=entry.id)
        store.mark_used(entry.id, token_id=token.id)
        return entry

    def verify_token(self, raw_token: str, *, source_address: str | None = None) -> AgentToken:
        return self._authenticate_agent(raw_token, source_address)

    # ---- import ----------------------------------------------------------
    def import_scan_directory(
        self, directory: Path | str, *, skipped: list[tuple[str, str]] | None = None
    ) -> list[ImportProposal]:
        self._require_unlocked()
        return scan_directory(Path(directory), skipped=skipped)

    def import_scan_files(
        self, files: list[Path | str], *, skipped: list[tuple[str, str]] | None = None
    ) -> list[ImportProposal]:
        self._require_unlocked()
        return scan_paths([Path(f) for f in files], skipped=skipped)

    def import_preview(self, proposals: list[ImportProposal]) -> list[dict[str, Any]]:
        self._require_unlocked()
        return preview(proposals)

    def import_apply(
        self, proposals: list[ImportProposal], *, confirm: bool = False
    ) -> ImportResult:
        self._require_unlocked()
        with self.change():
            result = apply_import(self._get_entries(), proposals, confirm=confirm)
            if confirm:
                self._get_activity().record(
                    "import",
                    "ok",
                    entry_name=",".join(result.created + result.updated)[:200] or None,
                )
        return result

    # ---- backup ----------------------------------------------------------
    def create_backup(self) -> bytes:
        """A backup for the owner to download."""
        data, _keyring, _db_key = self.make_backup()
        self._get_activity().record("backup", "ok")
        return data

    def make_backup(self) -> tuple[bytes, Keyring, bytes]:
        """A backup with the keys that it was made with. Not recorded."""
        db = self._require_unlocked()
        keyring, db_key = self._get_keys()
        return _create_backup(db, db_key, keyring), keyring, db_key

    @staticmethod
    def restore_backup(
        data: bytes,
        target_db_path: Path | str,
        *,
        password: str | None = None,
        recovery_key: str | None = None,
    ) -> Path:
        return _restore_backup(data, target_db_path, password=password, recovery_key=recovery_key)

    # ---- activity --------------------------------------------------------
    def list_activity(self, *, limit: int = 200) -> list[ActivityEvent]:
        self._require_unlocked()
        return self._get_activity().list(limit=limit)


# Thin proxies so the vault keeps one object but exposes familiar stores.
class EntryStoreProxy:
    def __init__(self, vault: Vault):
        self._vault = vault

    def _store(self) -> EntryStore:
        return self._vault._get_entries()

    def get(self, entry_id: str, *, reveal_secrets: bool = False) -> Entry:
        self._vault._require_unlocked()
        return self._store().get(entry_id, reveal_secrets=reveal_secrets)

    def get_by_name(self, name: str, *, reveal_secrets: bool = False) -> Entry:
        self._vault._require_unlocked()
        return self._store().get_by_name(name, reveal_secrets=reveal_secrets)

    def list(self, *, include_retired: bool = False) -> list[Entry]:
        self._vault._require_unlocked()
        return self._store().list_entries(include_retired=include_retired)

    def restore_version(
        self, entry_id: str, *, field_label: str, version: int, expected_revision: int
    ) -> Entry:
        return self._vault.restore_version(
            entry_id, field_label=field_label, version=version, expected_revision=expected_revision
        )


class TokenStoreProxy:
    def __init__(self, vault: Vault):
        self._vault = vault

    def authenticate(self, raw_token: str) -> AgentToken:
        return self._vault.authenticate_token(raw_token)


class ActivityProxy:
    def __init__(self, vault: Vault):
        self._vault = vault

    def list(self, *, limit: int = 200) -> list[ActivityEvent]:
        return self._vault.list_activity(limit=limit)


class SearchProxy:
    def __init__(self, vault: Vault):
        self._vault = vault

    def search(self, query: str, *, limit: int = 50) -> list[Entry]:
        return self._vault.search_entries(query, limit=limit)
