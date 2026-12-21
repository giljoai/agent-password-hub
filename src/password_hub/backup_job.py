"""Automatic backup: one encrypted file each night, in the folder that the owner mounts.

A daemon thread looks at the clock once a minute. It writes outside every lock of the
vault, so a slow or dead network share never holds up sign-in, Lock or an agent.
"""

from __future__ import annotations

import contextlib
import errno
import hashlib
import json
import logging
import os
import re
import secrets
import stat
import threading
from collections.abc import Callable, Iterable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Any

import sqlcipher3

from .backup import AUTOMATIC_BACKUP_KEY, _fsync_dir, check_backup
from .errors import (
    BackupError,
    DatabaseBusyError,
    HubError,
    HubLockedError,
    VaultDiskError,
    logger,
)
from .keyring import Keyring
from .vault import KEY_FILE_OTHER_PATH, KEY_FILE_PATH, Vault

if TYPE_CHECKING:
    from .hub_state import HubState

KEEP_DAYS = 14
DUE_HOUR_UTC = 2
RETRY_AFTER = timedelta(hours=1)
OLD_AFTER = timedelta(hours=48)
AHEAD = timedelta(minutes=1)  # names later than this come from a wrong clock
HANGS_AFTER = timedelta(minutes=10)
MARKER_MAX_BYTES = 1000
LOOK_EVERY_SECONDS = 60
STOP_WAIT_SECONDS = 5

# Why there is no new backup. Used for the hub log and, for a signed-in owner, in
# Settings. Never add values, paths or exception text.
BACKUP_MESSAGES = {
    "locked": (
        "The vault is locked. The hub makes the next automatic backup soon after the vault "
        "opens again."
    ),
    "folder_refused": (
        "The backup folder is, contains or lies inside the folder of the vault data or of the "
        "key file. The hub saves nothing there. Choose a separate folder."
    ),
    "folder_missing": (
        "The backup folder is missing, cannot be reached or reports an error. Check the folder, "
        "or connect the network share on the host. Then restart the hub."
    ),
    "folder_different": (
        "The marker file of this hub is missing or different. This looks like a different folder "
        "or a disconnected network share, so the hub saved nothing. Connect the share and restart "
        "the hub. If this is the right folder, confirm it and choose Back up now."
    ),
    "folder_unconfirmed": (
        "This vault was restored from a backup, so the hub does not know if this is the right "
        "backup folder. Check the folder, and that its network share is connected. Then confirm "
        "it and choose Back up now."
    ),
    "folder_no_access": (
        "The hub is not allowed to read or write in the backup folder. The folder must belong to "
        "the user that runs the hub (user id 10001 in the container) and must not be read-only."
    ),
    "folder_full": "The backup folder has no free space. Make space there.",
    "folder_hangs": (
        "A backup started more than 10 minutes ago and did not finish. The backup folder "
        "probably does not answer. Check the network share, then restart the hub."
    ),
    "stopped": (
        "The automatic backup is no longer running. Restart the hub. Until then, only Back up "
        "now makes a backup."
    ),
    "file_damaged": (
        "The new backup file was missing or not correct when the hub read it back, so it does "
        "not count. Check the disk or the network share."
    ),
    "vault_busy": "Another process is using the database of the vault.",
    "vault_error": (
        "The hub could not read or write its own vault. Check the free space on the disk of the "
        "vault data."
    ),
    "error": "The backup failed. The hub log shows the type of error.",
}
NEEDS_CONFIRMATION = {"folder_different", "folder_unconfirmed"}
OPEN_MODE_NOTE = (
    "The file system of the backup folder does not limit the backup files to their owner. This "
    "is normal for many network shares. The files are encrypted. Limit access on the share."
)
_ERRNO_REASONS = {
    errno.ENOSPC: "folder_full",
    errno.EDQUOT: "folder_full",
    errno.EACCES: "folder_no_access",
    errno.EPERM: "folder_no_access",
    errno.EROFS: "folder_no_access",
}


class BackupNotSavedError(HubError):
    """There is no new good backup. The message says why."""

    code = "BACKUP_NOT_SAVED"

    def __init__(self, reason: str) -> None:
        super().__init__(
            BACKUP_MESSAGES[reason],
            code="CONFIRM_REQUIRED" if reason in NEEDS_CONFIRMATION else None,
            details={"reason": reason},
        )
        self.reason = reason


def _reason(exc: Exception) -> str:
    if isinstance(exc, BackupNotSavedError):
        return exc.reason
    if isinstance(exc, HubLockedError):
        return "locked"
    if isinstance(exc, DatabaseBusyError):
        return "vault_busy"
    if isinstance(exc, (sqlcipher3.Error, VaultDiskError)):
        return "vault_error"
    if isinstance(exc, OSError):
        return _ERRNO_REASONS.get(exc.errno or 0, "folder_missing")
    return "error"


# ---- time and file names ----------------------------------------------------------


def latest_due_time(now: datetime) -> datetime:
    today = now.replace(hour=DUE_HOUR_UTC, minute=0, second=0, microsecond=0)
    return today if today <= now else today - timedelta(days=1)


def is_due(last_good: datetime | None, now: datetime) -> bool:
    """True if the last good backup is older than the latest due time. A time in the
    future comes from a wrong clock and does not count."""
    return last_good is None or not latest_due_time(now) <= last_good <= now


def file_name(hub_id: str, made_at: datetime) -> str:
    return f"giljo-aph-{hub_id}-{made_at:%Y%m%dT%H%M%SZ}.gphbackup"


def _own_backups(names: Iterable[str], hub_id: str) -> dict[str, datetime]:
    """This hub's own backups, with the time in the name."""
    pattern = re.compile(rf"giljo-aph-{re.escape(hub_id)}-([0-9]{{8}}T[0-9]{{6}}Z)\.gphbackup")
    own: dict[str, datetime] = {}
    for name in names:
        if match := pattern.fullmatch(name):
            with contextlib.suppress(ValueError):  # not a real date: not made by the hub
                own[name] = datetime.strptime(match[1], "%Y%m%dT%H%M%SZ").replace(tzinfo=UTC)
    return own


def time_for_new_name(names: Iterable[str], hub_id: str, now: datetime) -> datetime:
    """Now, or just after the latest own name of this moment, so that the new file sorts
    last. A file from a clock that was far ahead does not push new names ahead too."""
    latest = [made for made in _own_backups(names, hub_id).values() if made <= now + AHEAD]
    return max([now, *(made + timedelta(seconds=1) for made in latest)])


def files_to_delete(names: Iterable[str], hub_id: str, new: str) -> list[str]:
    """This hub's own backups that are no longer needed, oldest first.

    The newest backup of each of the newest 14 days that have one stays. The day is the
    UTC date in the name. The new backup always stays.
    """
    own = {name: made.date() for name, made in _own_backups(names, hub_id).items()}
    newest_of_day = {own[name]: name for name in sorted(own)}
    keep = {newest_of_day[day] for day in sorted(newest_of_day)[-KEEP_DAYS:]}
    return sorted(own.keys() - keep - {new})


# ---- the folder -------------------------------------------------------------------


def _real_locations(path: Path) -> tuple[Path, tuple[str, Path]]:
    """Where a folder really is: without links, and behind the mounts of a container."""
    real = Path(os.path.realpath(path))
    device, mounted_at, source = "", Path("/"), Path("/")
    with contextlib.suppress(OSError):
        for line in Path("/proc/self/mountinfo").read_text(errors="surrogateescape").splitlines():
            fields = [
                re.sub(r"\\([0-7]{3})", lambda code: chr(int(code[1], 8)), field)
                for field in line.split(" ")[:5]
            ]
            point = Path(fields[4])
            if real.is_relative_to(point) and point.is_relative_to(mounted_at):
                device, mounted_at, source = fields[2], point, Path(fields[3])
    return real, (device, source / real.relative_to(mounted_at))


def overlaps(first: Path, second: Path) -> bool:
    """True if one folder is, contains or lies inside the other."""

    def related(a: Path, b: Path) -> bool:
        return a.is_relative_to(b) or b.is_relative_to(a)

    (real_a, (device_a, disk_a)), (real_b, (device_b, disk_b)) = (
        _real_locations(first), _real_locations(second),
    )
    return related(real_a, real_b) or (device_a == device_b and related(disk_a, disk_b))


def _read(path: Path, limit: int = -1) -> bytes:
    """Read a normal file, if possible from the disk and not from memory."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise FileNotFoundError(errno.ENOENT, "not a normal file")
        if hasattr(os, "posix_fadvise"):
            os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)
        with open(fd, "rb", closefd=False) as handle:
            return handle.read(limit)
    finally:
        os.close(fd)


def _write(target: Path, temporary: Path, data: bytes, db_key: bytes | None = None) -> bool:
    """Write, sync, read back, compare, then rename. With a key, also open the backup.

    Returns False if others than the owner may have access to the file.
    """
    temporary.unlink(missing_ok=True)  # a stopped backup can leave it
    try:
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with open(fd, "wb") as handle:
            with contextlib.suppress(OSError):
                os.fchmod(fd, 0o600)
            handle.write(data)
            handle.flush()
            os.fsync(fd)
            owner_only = stat.S_IMODE(os.fstat(fd).st_mode) == 0o600
        try:
            saved = _read(temporary)
            if saved != data:
                raise BackupNotSavedError("file_damaged")
            if db_key is not None:
                check_backup(saved, db_key)
            os.replace(temporary, target)
        except (FileNotFoundError, BackupError) as exc:
            raise BackupNotSavedError("file_damaged") from exc
    except Exception:
        with contextlib.suppress(OSError):
            temporary.unlink(missing_ok=True)
        raise
    _fsync_dir(target.parent)
    return owner_only


def _delete_old_backups(folder: Path, hub_id: str, new: str) -> None:
    try:
        with os.scandir(folder) as found:
            names = [item.name for item in found if item.is_file(follow_symlinks=False)]
        for name in files_to_delete(names, hub_id, new):
            (folder / name).unlink(missing_ok=True)
    except OSError as exc:
        logger.warning(
            "Automatic backup: the new backup is good, but an old one could not be deleted (%s)",
            type(exc).__name__,
        )


# ---- what the vault remembers -----------------------------------------------------


def _load(vault: Vault) -> dict[str, Any]:
    row = vault._require_unlocked().query_one(
        "SELECT value FROM meta WHERE key = ?", (AUTOMATIC_BACKUP_KEY,)
    )
    state: dict[str, Any] = json.loads(row["value"]) if row else {}
    return state


def _save(vault: Vault, **changes: Any) -> dict[str, Any]:
    state = {**_load(vault), **changes}
    vault._require_unlocked().execute(
        "INSERT INTO meta (key, value) VALUES (?, ?) "
        "ON CONFLICT (key) DO UPDATE SET value = excluded.value",
        (AUTOMATIC_BACKUP_KEY, json.dumps(state)),
    )
    return state


def _time(state: dict[str, Any], name: str) -> datetime | None:
    return datetime.fromisoformat(state[name]) if state.get(name) else None


def _keys_id(keyring: Keyring) -> str:
    """Changes with the owner password and the recovery key. Holds neither."""
    envelopes = json.dumps(keyring.envelopes_dict(), sort_keys=True).encode("utf-8")
    return hashlib.sha256(envelopes).hexdigest()


class BackupJob:
    def __init__(self, hub: HubState) -> None:
        self._hub = hub
        self.clock: Callable[[], datetime] = lambda: datetime.now(UTC)
        self._running = threading.Lock()  # one backup at a time
        self._began = self.clock()
        self._wake = threading.Event()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._logged = ""
        self.reset()

    @property
    def folder(self) -> Path | None:
        return self._hub.config.backup_dir

    def reset(self) -> None:
        """The hub has a new vault, so what happened to the old one does not count."""
        self._failure: tuple[str, datetime] | None = None
        self._folder_state = "not_checked"
        self.wake()

    def wake(self) -> None:
        self._wake.set()

    # ---- the task --------------------------------------------------------------

    def start(self) -> None:
        if self.folder is None:
            return
        logger.info("Automatic backup is on.")
        self._stop = threading.Event()
        self.wake()
        self._thread = threading.Thread(
            target=self._loop, args=(self._stop,), name="automatic-backup", daemon=True
        )
        self._thread.start()

    def stop(self) -> None:
        """End the task. A backup that hangs on a dead share ends with the process."""
        self._stop.set()
        self.wake()
        if self._thread is not None:
            self._thread.join(STOP_WAIT_SECONDS)
            self._thread = None

    def _loop(self, stop: threading.Event) -> None:
        while not stop.is_set():
            woken = self._wake.is_set()
            if woken:  # else a wake-up at this very moment would be lost
                self._wake.clear()
            self.look(woken=woken)
            self._wake.wait(LOOK_EVERY_SECONDS)

    def look(self, *, woken: bool = False) -> None:
        """Make a backup if one is due. Never raises.

        ``woken`` is true at start and after the vault opened or its keys changed. Then
        the hub also checks the folder, and does not wait for the next retry.
        """
        if self.folder is None or not self._running.acquire(blocking=False):
            return
        vault = self._hub.vault
        now = self._began = self.clock()
        try:
            self._look(vault, self.folder, now, woken=woken)
        except Exception as exc:
            self._failed(vault, exc, now)
        finally:
            self._running.release()

    def _look(self, vault: Vault, folder: Path, now: datetime, *, woken: bool) -> None:
        if vault.locked:
            with contextlib.suppress(OSError):
                if vault.first_run:
                    return
            raise HubLockedError()
        failure = self._failure
        if failure and not woken and timedelta(0) <= now - failure[1] < RETRY_AFTER:
            return
        state = _load(vault)
        # A failure of the vault can hide that a backup did not even begin.
        vault_failed = failure is not None and not failure[0].startswith("folder_")
        if vault_failed or self._is_due(vault, state, now):
            self._back_up(vault, folder, now)
        elif woken or failure:
            self._check_folder(vault, folder, state)
            if state.get("failure"):
                _save(vault, failure=None)
            self._failure, self._logged = None, ""

    def back_up_now(self, *, confirm_folder: bool = False) -> None:
        if self.folder is None:
            raise HubError("Automatic backup is off, so there is no folder.", code="BACKUP_OFF")
        if not self._running.acquire(blocking=False):
            raise HubError(
                "Another backup is running. Wait a moment, then look at the last good backup.",
                code="BACKUP_RUNNING",
            )
        vault = self._hub.vault
        now = self._began = self.clock()
        try:
            self._back_up(vault, self.folder, now, confirm_folder=confirm_folder)
        except Exception as exc:
            self._failed(vault, exc, now)
            if isinstance(exc, HubError):
                raise
            raise BackupNotSavedError(_reason(exc)) from exc
        finally:
            self._running.release()

    # ---- one backup ------------------------------------------------------------

    @staticmethod
    def _is_due(vault: Vault, state: dict[str, Any], now: datetime) -> bool:
        return (
            is_due(_time(state, "last_good"), now)
            or bool(state.get("unfinished"))  # one began, also by hand, and was not good
            # Older files open only with the older password or recovery key.
            or state.get("keys") != _keys_id(vault._get_keys()[0])
        )

    def _back_up(
        self, vault: Vault, folder: Path, now: datetime, *, confirm_folder: bool = False
    ) -> None:
        # First write to the vault: if that fails, no file that nobody counts is made.
        with vault.change():
            known = _load(vault)
            state = _save(
                vault,
                hub_id=known.get("hub_id") or secrets.token_hex(8),
                on_since=known.get("on_since") or now.isoformat(),
                unfinished=True,
            )
        self._check_folder(vault, folder, state, confirm=confirm_folder)
        hub_id = state["hub_id"]
        data, keyring, db_key = vault.make_backup()
        made_at = time_for_new_name(os.listdir(folder), hub_id, now)
        while os.path.lexists(folder / file_name(hub_id, made_at)):
            made_at += timedelta(seconds=1)
        name = file_name(hub_id, made_at)
        owner_only = _write(folder / name, self._temporary(folder, hub_id), data, db_key)
        try:
            with vault.change():
                _save(
                    vault,
                    last_good=now.isoformat(),
                    keys=_keys_id(keyring),
                    owner_only=owner_only,
                    failure=None,
                    unfinished=False,
                )
                vault._get_activity().record("automatic_backup", "ok")
        except HubError as exc:
            exc.message = (
                "The new backup file is complete, but the hub could not note that in the vault. "
                f"{exc.message}"
            )
            exc.details["file_saved"] = True
            raise
        self._failure, self._logged = None, ""
        logger.info("Automatic backup: saved and checked.")
        if not owner_only and state.get("owner_only") is not False:
            logger.warning("Automatic backup: %s", OPEN_MODE_NOTE)
        _delete_old_backups(folder, hub_id, name)

    @staticmethod
    def _temporary(folder: Path, hub_id: str) -> Path:
        return folder / f"giljo-aph-{hub_id}.tmp"

    def _check_folder(
        self, vault: Vault, folder: Path, state: dict[str, Any], *, confirm: bool = False
    ) -> None:
        """Refuse a folder that is not the one the owner chose.

        A disconnected share leaves an empty local folder behind. The marker file in the
        right folder shows the difference. Its folder id is new for each confirmed folder,
        so an earlier folder is never taken for the current one. What was good in the earlier
        folder does not count for the new one.
        """
        saved = vault.key_file_setting()
        private = [vault.db_path, self._hub.config.key_file_path]
        private += [Path(saved[name]) for name in (KEY_FILE_PATH, KEY_FILE_OTHER_PATH)
                    if name in saved]
        if any(path is not None and overlaps(folder, path.parent) for path in private):
            raise BackupNotSavedError("folder_refused")
        if not folder.is_dir():
            raise BackupNotSavedError("folder_missing")
        hub_id, folder_id = state["hub_id"], state.get("folder_id")
        marker = folder / f"giljo-aph-{hub_id}-folder.txt"
        if folder_id is not None:
            try:
                same = _read(marker, MARKER_MAX_BYTES) == self._marker_text(hub_id, folder_id)
            except OSError as exc:
                if exc.errno not in (errno.ENOENT, errno.ELOOP):
                    raise
                same = False
            if not same and not confirm:
                raise BackupNotSavedError("folder_different")
            if not same:
                folder_id = None
        elif state.get("restored") and not confirm:
            raise BackupNotSavedError("folder_unconfirmed")
        if folder_id is None:
            folder_id = secrets.token_hex(8)
            text = self._marker_text(hub_id, folder_id)
            _write(marker, self._temporary(folder, hub_id), text)
            with vault.change():
                _save(
                    vault,
                    folder_id=folder_id,
                    last_good=None,
                    # The warning counts on from the last backup that was good somewhere.
                    on_since=state.get("last_good") or state["on_since"],
                )
        self._folder_state = "ready"

    @staticmethod
    def _marker_text(hub_id: str, folder_id: str) -> bytes:
        return (
            "Giljo Agent Password HUB saves automatic backups in this folder. It reads this "
            "file to be sure that this is the right folder. Do not change or delete it.\n"
            f"Hub: {hub_id}\nFolder: {folder_id}\n"
        ).encode("ascii")

    def _failed(self, vault: Vault, exc: Exception, now: datetime) -> None:
        reason = _reason(exc)
        if reason != self._logged:
            self._logged = reason
            logger.log(
                logging.INFO if reason == "locked" else logging.WARNING,
                "Automatic backup: %s%s",
                BACKUP_MESSAGES[reason],
                f" ({type(exc).__name__})" if reason == "error" else "",
            )
        if reason == "locked":
            self._failure = None
            return
        self._failure = (reason, now)
        if reason.startswith("folder_"):
            self._folder_state = "problem"
        # Settings and the log show the reason also if the vault cannot save it.
        with contextlib.suppress(Exception), vault.change():
            if _load(vault).get("failure") != reason:
                _save(vault, failure=reason)
                vault._get_activity().record("automatic_backup", "warning", field=reason)

    # ---- what the owner sees ---------------------------------------------------

    def warning(self) -> str:
        """The warning for signed-in pages, or an empty text. Does not touch the folder."""
        if self.folder is None or self._hub.vault.locked:
            return ""
        state = _load(self._hub.vault)
        last_good = _time(state, "last_good")
        since = last_good or _time(state, "on_since")
        if since is None or abs(self.clock() - since) <= OLD_AFTER:
            return ""
        if last_good is None:
            return "Automatic backup is on, but the backup folder has no good backup yet."
        return "Automatic backup is on, but the last good backup is older than 48 hours."

    def info(self) -> dict[str, Any]:
        """State for a signed-in owner only. Does not touch the folder: it can hang."""
        vault, now = self._hub.vault, self.clock()
        failure = self._failure
        ended = False  # no more tries without a restart
        if self._running.locked() and now - self._began > HANGS_AFTER:
            failure, ended = ("folder_hangs", self._began), True
        elif self._thread is not None and not self._thread.is_alive():
            failure, ended = ("stopped", self._began), True
        info: dict[str, Any] = {
            "enabled": self.folder is not None,
            "folder": str(self.folder) if self.folder is not None else None,
            "folder_state": "problem" if ended else self._folder_state,
            "needs_confirmation": failure is not None and failure[0] in NEEDS_CONFIRMATION,
            "last_good_at": None,
            "last_error": None,
            "next_due_at": None,
            "owner_only_files": None,
            "warning": self.warning() or None,
        }
        if self.folder is None or vault.locked:
            return info
        state = _load(vault)
        info["last_good_at"] = state.get("last_good")
        info["owner_only_files"] = state.get("owner_only")
        next_due: datetime | None = latest_due_time(now) + timedelta(days=1)
        if failure is not None:
            info["last_error"] = {
                "reason": failure[0],
                "message": BACKUP_MESSAGES[failure[0]],
                "at": failure[1].isoformat(),
            }
            next_due = None if ended else failure[1] + RETRY_AFTER
        elif self._is_due(vault, state, now):
            next_due = now
        info["next_due_at"] = next_due.isoformat() if next_due else None
        return info
