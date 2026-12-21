"""Automatic backup: a checked, encrypted file each night, and a warning when it stops.

The clock is an argument, so no test waits for a real hour. A hard stop is simulated with
a BaseException at the exact step.
"""

from __future__ import annotations

import asyncio
import errno
import html
import json
import os
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx2
import pytest
import test_automatic_open as automatic
from fastapi.testclient import TestClient
from test_automatic_open import CANARY, PASSWORD, Hub, Lines, browser, sign_in
from test_recovery_and_restart_gaps import HardStop, agent_tool_call, logged_by, quiet_browser
from test_regressions import _compose_config

import password_hub.backup_job as job_module
import password_hub.vault as vault_module
from password_hub import Vault
from password_hub.app import create_app, create_full_app_from_env
from password_hub.backup import check_backup, verify_backup
from password_hub.backup_job import (
    BACKUP_MESSAGES,
    KEEP_DAYS,
    BackupJob,
    file_name,
    files_to_delete,
    is_due,
    overlaps,
)
from password_hub.errors import BackupError, HubError
from password_hub.hub_state import AppConfig

hub = automatic.hub
hub_log = automatic.hub_log

START = datetime(2026, 3, 10, 12, 0, tzinfo=UTC)
NEW_PASSWORD = "synthetic new password"
HUB_ID = "0123456789abcdef"


class Night:
    """A hub with a backup folder and a clock that a test moves."""

    def __init__(self, hub: Hub, folder: Path) -> None:
        self.hub, self.folder, self.now = hub, folder, START
        self.restart()

    def restart(self) -> None:
        self.app = self.hub.start()
        self.state = self.app.state.hub
        self.job: BackupJob = self.state.backups
        self.job.clock = lambda: self.now

    @property
    def vault(self) -> Vault:
        vault: Vault = self.state.vault
        return vault

    def look(self, later: timedelta = timedelta(0), *, woken: bool = False) -> None:
        self.now += later
        self.job.look(woken=woken)

    def files(self) -> list[str]:
        return sorted(path.name for path in self.folder.glob("*.gphbackup"))

    def newest(self) -> bytes:
        return (self.folder / self.files()[-1]).read_bytes()

    def marker(self) -> Path:
        [path] = self.folder.glob("giljo-aph-*-folder.txt")
        return path

    def temporary(self) -> list[Path]:
        return list(self.folder.glob("*.tmp"))

    def reason(self) -> str | None:
        error = self.job.info()["last_error"]
        return error["reason"] if error else None

    def activity(self) -> list[tuple[str, str | None]]:
        return [
            (event.outcome, event.field)
            for event in reversed(self.vault.list_activity())
            if event.action == "automatic_backup"
        ]


@pytest.fixture()
def night(hub: Hub, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Night]:
    folder = tmp_path / "backup folder"
    folder.mkdir()
    monkeypatch.setenv("GPH_BACKUP_DIR", str(folder))
    made = Night(hub, folder)
    yield made
    made.job.stop()


def opens(data: bytes, password: str) -> bool:
    try:
        verify_backup(data, password=password)
    except BackupError as exc:
        assert exc.code == "BACKUP_WRONG_KEY"
        return False
    return True


# ---- when, names and deletion ---------------------------------------------------


@pytest.mark.parametrize(
    ("last_good", "due"),
    [
        (None, True),
        ("2026-03-10T02:00:00", False),
        ("2026-03-10T01:59:59", True),
        ("2026-03-10T11:00:00", False),
        ("2026-03-11T02:00:00", True),  # in the future: from a wrong clock
    ],
)
def test_due_rule(last_good: str | None, due: bool) -> None:
    time_of = datetime.fromisoformat(last_good).replace(tzinfo=UTC) if last_good else None
    assert is_due(time_of, START) is due


def test_due_rule_before_two_o_clock() -> None:
    now = START.replace(hour=1)
    assert not is_due(START - timedelta(days=1), now)
    assert is_due((START - timedelta(days=1)).replace(hour=1), now)


def test_only_own_files_are_ever_chosen_for_deletion() -> None:
    own = [file_name(HUB_ID, START + timedelta(days=day)) for day in range(20)]
    others = [
        own[0] + ".bak", "x" + own[0], own[0].upper(), own[0].replace("gphbackup", "tmp"),
        own[0].replace(HUB_ID, "f" * 16), f"giljo-aph-{HUB_ID}-99999999T999999Z.gphbackup",
        f"giljo-aph-{HUB_ID}-folder.txt", own[0] + "\n", "giljo-aph-backup.gphbackup", "notes.txt",
    ]
    assert files_to_delete([*reversed(own), *others], HUB_ID, own[-1]) == own[: 20 - KEEP_DAYS]
    assert files_to_delete(own[:KEEP_DAYS], HUB_ID, own[0]) == []


def test_the_newest_backup_of_each_of_the_newest_days_stays() -> None:
    def at(day: int, hour: int) -> str:
        return file_name(HUB_ID, START.replace(hour=0) + timedelta(days=day, hours=hour))

    # Days without a backup do not count, and a day is a date in UTC.
    days = [*range(0, 10, 2), *range(30, 45)]
    names = [at(day, hour) for day in days for hour in (0, 2, 23)]
    kept = sorted(set(names) - set(files_to_delete(names, HUB_ID, at(44, 23))))
    assert kept == [at(day, 23) for day in range(31, 45)]
    # A wrong clock gave the new file an old name: it stays, and costs no other day.
    for new in (at(31, 2), at(0, 0)):
        kept = sorted(set(names) - set(files_to_delete(names, HUB_ID, new)))
        assert kept == sorted([new, *(at(day, 23) for day in range(31, 45))])


def test_fifteen_backups_leave_fourteen_and_every_other_file(night: Night) -> None:
    night.look()
    hub_id = night.marker().name.split("-")[2]
    old = START - timedelta(days=400)
    outside = night.folder.parent / "outside.gphbackup"
    outside.write_text("synthetic")
    link = night.folder / file_name(hub_id, old)
    link.symlink_to(outside)
    inside = night.folder / file_name(hub_id, old + timedelta(days=1))
    inside.mkdir()
    (inside / file_name(hub_id, old)).write_text("synthetic")
    strangers = [night.folder / file_name("f" * 16, old), night.folder / "photo.jpg"]
    for path in strangers:
        path.write_text("synthetic")
    first = file_name(hub_id, START)
    for _ in range(1, 15):
        assert (night.folder / first).exists()
        night.look(timedelta(days=1))
    own = [name for name in night.files() if hub_id in name and (night.folder / name).is_file()
           and not (night.folder / name).is_symlink()]
    assert len(own) == KEEP_DAYS and first not in own
    assert link.is_symlink() and outside.exists() and (inside / file_name(hub_id, old)).exists()
    assert all(path.exists() for path in strangers)
    assert night.activity() == [("ok", None)] * 15


def test_old_file_that_cannot_be_deleted_does_not_spoil_the_backup(
    night: Night, monkeypatch: pytest.MonkeyPatch, hub_log: Lines
) -> None:
    night.look()

    def refused(*args: Any) -> Any:
        raise PermissionError(errno.EACCES, "synthetic private path")

    monkeypatch.setattr(os, "scandir", refused)
    night.look(timedelta(days=1))
    assert night.reason() is None and len(night.files()) == 2
    assert "an old one could not be deleted (PermissionError)" in logged_by(hub_log)
    assert "synthetic private path" not in logged_by(hub_log)


# ---- a good backup --------------------------------------------------------------


def test_one_backup_a_day_and_a_missed_night_runs_after_the_start(night: Night) -> None:
    night.look(woken=True)
    assert len(night.files()) == 1
    for _ in range(13):
        night.look(timedelta(hours=1))  # until 01:00
        night.look(woken=True)
    assert len(night.files()) == 1
    night.look(timedelta(hours=1))
    assert len(night.files()) == 2
    night.now += timedelta(days=3, hours=5)
    night.restart()
    night.look(woken=True)
    assert len(night.files()) == 3
    assert night.job.info()["last_good_at"] == night.now.isoformat()
    assert night.job.info()["next_due_at"] == "2026-03-15T02:00:00+00:00"


def test_backup_file_is_private_encrypted_and_names_no_secret(
    night: Night, hub_log: Lines
) -> None:
    client = browser(night.app)
    sign_in(client)
    night.look()
    [name] = night.files()
    assert (night.folder / name).stat().st_mode & 0o777 == 0o600
    assert night.marker().stat().st_mode & 0o777 == 0o600 and not night.temporary()
    assert opens(night.newest(), PASSWORD)
    shown = "\n".join(
        [logged_by(hub_log), str(list(night.folder.iterdir()))]
        + [client.get(page).text for page in ("/settings", "/activity", "/api/v1/settings")]
        + [path.read_text() for path in night.folder.iterdir()]
    )
    made = night.hub
    for secret in (CANARY, PASSWORD, made.recovery_key, made.key_hex, made.agent_token):
        assert secret not in shown
    assert "Automatic backup: saved and checked." in logged_by(hub_log)


def test_share_without_owner_only_files_is_said_once(
    night: Night, monkeypatch: pytest.MonkeyPatch, hub_log: Lines
) -> None:
    def no_modes(fd: int, mode: int) -> None:
        os.chmod(fd, 0o755)
        raise PermissionError(errno.EPERM, "synthetic")

    monkeypatch.setattr(os, "fchmod", no_modes)
    night.look()
    night.look(timedelta(days=1))
    assert len(night.files()) == 2 and night.reason() is None
    assert logged_by(hub_log).count("does not limit the backup files") == 1
    client = browser(night.app)
    sign_in(client)
    assert "does not limit the backup files" in client.get("/settings").text


def test_restore_of_an_automatic_backup_in_a_clean_hub(
    night: Night, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    night.look()
    clean = tmp_path / "clean" / "vault.db"
    clean.parent.mkdir()
    monkeypatch.setenv("GPH_DB_PATH", str(clean))
    monkeypatch.setenv("GPH_KEY_FILE_PATH", str(tmp_path / "clean-key" / "hub.key"))
    app = create_full_app_from_env()
    client = browser(app)
    restored = client.post(
        "/api/v1/backup/restore",
        files={"file": ("a.gphbackup", night.newest())},
        data={"password": PASSWORD},
    )
    assert restored.status_code == 200, restored.text
    # A restored hub cannot know its folder: the share can be disconnected, or it is the
    # folder of the hub that the backup came from. So it writes nothing before a yes.
    original = {path: path.read_bytes() for path in night.folder.iterdir()}
    copy = app.state.hub.backups
    copy.clock = lambda: START + timedelta(hours=1)
    sign_in(client)
    copy.look()
    info = copy.info()
    assert info["last_error"]["reason"] == "folder_unconfirmed" and info["needs_confirmation"]
    assert info["folder_state"] == "problem" and info["last_good_at"] is None
    with pytest.raises(HubError) as refused:
        copy.back_up_now()
    assert refused.value.code == "CONFIRM_REQUIRED"
    assert {path: path.read_bytes() for path in night.folder.iterdir()} == original
    copy.back_up_now(confirm_folder=True)
    # The copy is a hub of its own: on the same day and in the same folder it never
    # deletes the backups of the hub that it came from.
    answer = agent_tool_call(
        app, night.hub.agent_token, "get_entry", {"entry": night.hub.entry.id}
    )
    assert "Synthetic API" in answer and CANARY not in answer
    assert len(night.files()) == 2 and len(list(night.folder.glob("*-folder.txt"))) == 2
    assert {path: path.read_bytes() for path in original} == original


# ---- failures -------------------------------------------------------------------


def os_error(number: int) -> Callable[..., Any]:
    def fail(*args: Any, **kwargs: Any) -> Any:
        raise OSError(number, "synthetic private text")

    return fail


def damaged_read(path: Path, limit: int = -1) -> bytes:
    data = REAL_READ(path, limit)
    return data[:-9] if path.suffix == ".tmp" else data


def other_backup(path: Path, limit: int = -1) -> bytes:
    """The disk answers with an older backup, which is complete and fits the key."""
    older = sorted(path.parent.glob("*.gphbackup"))[-1]
    return REAL_READ(older if path.suffix == ".tmp" else path, limit)


def vanished(path: Path) -> bytes:
    path.unlink()
    return REAL_READ(path)


REAL_READ = job_module._read

FAILURES: list[tuple[str, Any, str]] = [
    ("os.fsync", os_error(errno.ENOSPC), "folder_full"),
    ("os.fsync", os_error(errno.EDQUOT), "folder_full"),
    ("os.fsync", os_error(errno.EIO), "folder_missing"),
    ("os.replace", os_error(errno.EACCES), "folder_no_access"),
    ("os.replace", os_error(errno.EROFS), "folder_no_access"),
    ("os.replace", os_error(errno.ESTALE), "folder_missing"),
    ("_read", damaged_read, "file_damaged"),
    ("_read", other_backup, "file_damaged"),
    ("check_backup", lambda *args: verify_backup(b"synthetic"), "file_damaged"),
]


@pytest.mark.parametrize(("step", "fail", "reason"), FAILURES)
def test_failed_backup_changes_nothing_in_the_folder(
    night: Night, monkeypatch: pytest.MonkeyPatch, hub_log: Lines, step: str, fail: Any, reason: str
) -> None:
    for day in range(KEEP_DAYS):
        night.look(timedelta(days=min(day, 1)))
    extra = night.folder / file_name(night.marker().name.split("-")[2], START - timedelta(days=9))
    extra.write_text("synthetic")
    before = {path.name: path.read_bytes() for path in night.folder.iterdir()}
    last_good = night.job.info()["last_good_at"]
    with monkeypatch.context() as patched:
        target: Any = job_module
        *modules, name = step.split(".")
        for module in modules:
            target = getattr(target, module)
        patched.setattr(target, name, fail)
        night.look(timedelta(days=1))
        assert night.reason() == reason
        assert {path.name: path.read_bytes() for path in night.folder.iterdir()} == before
        for _ in range(5):
            night.look(timedelta(hours=1))
    info = night.job.info()
    assert info["last_good_at"] == last_good
    assert info["next_due_at"] == (night.now + timedelta(hours=1)).isoformat()
    # The hourly retries add no more lines.
    assert logged_by(hub_log).count(BACKUP_MESSAGES[reason]) == 1
    assert night.activity()[-2:] == [("ok", None), ("warning", reason)]
    assert "synthetic" not in logged_by(hub_log)
    night.look(timedelta(minutes=59))
    assert night.reason() == reason, "it tried again within the hour"
    night.look(timedelta(minutes=1))
    assert night.reason() is None and len(night.files()) == KEEP_DAYS and not extra.exists()
    assert night.activity()[-1] == ("ok", None)


def test_backup_that_vanishes_before_the_check_does_not_count(
    night: Night, monkeypatch: pytest.MonkeyPatch
) -> None:
    night.look()
    read = job_module._read
    monkeypatch.setattr(
        job_module,
        "_read",
        lambda path, limit=-1: vanished(path) if path.suffix == ".tmp" else read(path, limit),
    )
    night.look(timedelta(days=1))
    assert night.reason() == "file_damaged" and len(night.files()) == 1


def test_really_full_disk(night: Night) -> None:
    """/dev/full answers every write with a real "no space" error."""
    night.look()
    device = os.open("/dev/full", os.O_WRONLY)
    try:
        with pytest.raises(OSError) as caught, open(device, "wb", closefd=False) as handle:
            handle.write(b"x")
    finally:
        os.close(device)
    assert job_module._reason(caught.value) == "folder_full"


@pytest.mark.skipif(os.geteuid() == 0, reason="root may write everywhere")
def test_folder_without_write_access_and_missing_folder(night: Night) -> None:
    night.folder.chmod(0o500)
    night.look()
    assert night.reason() == "folder_no_access" and not night.files()
    night.folder.chmod(0o700)
    night.look(timedelta(hours=1))
    assert night.reason() is None and len(night.files()) == 1
    away = night.folder.rename(night.folder.parent / "away")
    night.look(timedelta(days=1))
    assert night.reason() == "folder_missing" and not night.folder.exists()
    away.rename(night.folder)
    night.look(timedelta(hours=1))
    assert night.reason() is None and len(night.files()) == 2


def test_vault_that_cannot_be_written_makes_no_file(night: Night) -> None:
    night.look()
    conn = night.vault._require_unlocked().conn
    conn.execute(
        "CREATE TRIGGER synthetic_block BEFORE UPDATE ON meta "
        "BEGIN SELECT RAISE(ABORT, 'synthetic failure: disk is full'); END"
    )
    for _ in range(3):
        night.look(timedelta(days=1))
    assert night.reason() == "vault_error" and len(night.files()) == 1
    conn.execute("DROP TRIGGER synthetic_block")
    night.look(timedelta(hours=1))
    assert night.reason() is None and len(night.files()) == 2


def test_unknown_error_is_logged_by_type_only(
    night: Night, monkeypatch: pytest.MonkeyPatch, hub_log: Lines
) -> None:
    def broken(*args: Any) -> Any:
        raise RuntimeError("synthetic private text")

    monkeypatch.setattr(job_module, "_write", broken)
    night.look()
    assert night.reason() == "error" and "(RuntimeError)" in logged_by(hub_log)
    assert "synthetic" not in logged_by(hub_log)


def test_locked_vault_waits_for_the_next_sign_in(night: Night, hub_log: Lines) -> None:
    night.vault.lock()
    for _ in range(3):
        night.look(timedelta(days=1))
    assert not list(night.folder.iterdir())
    assert logged_by(hub_log).count(BACKUP_MESSAGES["locked"]) == 1
    night.job._wake.clear()
    sign_in(browser(night.app))
    assert night.job._wake.is_set(), "the sign-in does not wake the task"
    night.look(woken=True)
    assert len(night.files()) == 1


def test_a_hub_without_a_vault_stays_silent(
    tmp_path: Path, hub_log: Lines
) -> None:
    folder = tmp_path / "backups"
    folder.mkdir()
    config = AppConfig(tmp_path / "data" / "vault.db", secure_cookies=False, backup_dir=folder)
    app = create_app(config=config)
    app.state.hub.backups.look(woken=True)
    assert not list(folder.iterdir()) and "locked" not in logged_by(hub_log)
    answer = browser(app).post(
        "/api/v1/bootstrap",
        json={"password": PASSWORD, "confirm_recovery_key_stored": True},
    )
    assert answer.status_code == 201
    app.state.hub.backups.look(woken=True)
    assert len(list(folder.glob("*.gphbackup"))) == 1


# ---- overlaps and hard stops ----------------------------------------------------


def during_the_backup(
    night: Night, monkeypatch: pytest.MonkeyPatch, action: Callable[[], Any]
) -> None:
    """Run ``action`` once, after the vault was read and before the file is saved."""
    real, pending = check_backup, [action]

    def checked(*args: Any) -> None:
        if pending:
            pending.pop()()
        real(*args)

    monkeypatch.setattr(job_module, "check_backup", checked)


def test_password_change_makes_a_new_backup_due(night: Night) -> None:
    night.look()
    night.job._wake.clear()
    night.vault.change_password(PASSWORD, NEW_PASSWORD)
    assert night.job._wake.is_set()
    night.look(timedelta(minutes=1), woken=True)
    assert opens(night.newest(), NEW_PASSWORD) and len(night.activity()) == 2
    night.look(timedelta(minutes=1), woken=True)
    assert len(night.activity()) == 2


def test_password_change_during_a_backup_gives_a_second_backup(
    night: Night, monkeypatch: pytest.MonkeyPatch
) -> None:
    during_the_backup(
        night, monkeypatch, lambda: night.vault.change_password(PASSWORD, NEW_PASSWORD)
    )
    night.look()
    assert opens(night.newest(), PASSWORD)
    night.look(timedelta(minutes=1))
    assert opens(night.newest(), NEW_PASSWORD) and len(night.activity()) == 2


@pytest.mark.parametrize("change", ["lock", "recovery", "restore"])
def test_backup_that_meets_a_lock_recovery_or_restore(
    night: Night, monkeypatch: pytest.MonkeyPatch, change: str
) -> None:
    client = browser(night.app)
    csrf = sign_in(client)
    old = night.vault.create_backup()
    password = PASSWORD

    def act() -> None:
        if change == "lock":
            assert client.post("/api/v1/auth/lock", headers=csrf).status_code == 200
        elif change == "recovery":
            night.vault.recover(night.hub.recovery_key, NEW_PASSWORD)
        else:
            answer = client.post(
                "/api/v1/backup/restore",
                headers=csrf,
                files={"file": ("a.gphbackup", old)},
                data={"password": PASSWORD, "confirm": "1"},
            )
            assert answer.status_code == 200, answer.text

    during_the_backup(night, monkeypatch, act)
    night.look()
    assert night.vault.locked and not night.temporary()
    # What was saved is complete, but the vault could not count it.
    assert opens(night.newest(), PASSWORD)
    if change == "recovery":
        password = NEW_PASSWORD
    night.vault.unlock(password)
    assert night.activity() == []
    night.look(timedelta(minutes=1), woken=True)
    if change == "restore":
        assert night.reason() == "folder_unconfirmed"
        night.job.back_up_now(confirm_folder=True)
        assert night.activity() == [("warning", "folder_unconfirmed"), ("ok", None)]
        assert night.reason() is None and opens(night.newest(), password)
        night.look(timedelta(days=1))  # and from now on by itself
        assert night.activity()[-1] == ("ok", None) and night.reason() is None
        return
    assert night.reason() is None and opens(night.newest(), password)
    assert night.activity() == [("ok", None)]


def test_second_trigger_does_not_start_a_second_backup(
    night: Night, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = browser(night.app)
    csrf = sign_in(client)
    answers: list[Any] = []

    def second() -> None:
        night.look(woken=True)
        answers.append(client.post("/api/v1/backup/now", headers=csrf, json={}))
        # The hub works while a backup runs.
        answers.append(client.get("/api/v1/entries"))

    during_the_backup(night, monkeypatch, second)
    night.look()
    assert answers[0].status_code == 409
    assert answers[0].json()["error"]["code"] == "BACKUP_RUNNING"
    assert answers[1].status_code == 200 and len(night.files()) == 1


def test_backups_in_the_same_second_never_replace_each_other(
    night: Night, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(job_module, "_delete_old_backups", lambda *args: None)
    night.job.back_up_now()
    first = night.newest()
    night.job.back_up_now()
    assert len(night.files()) == 2 and (night.folder / night.files()[0]).read_bytes() == first


@pytest.mark.parametrize("step", ["_read", "check_backup", "os.replace", "_fsync_dir"])
def test_hard_stop_leaves_at_most_one_temporary_file(
    night: Night, monkeypatch: pytest.MonkeyPatch, step: str
) -> None:
    def stop(*args: Any) -> None:
        raise HardStop

    with monkeypatch.context() as patched:
        target: Any = os if step == "os.replace" else job_module
        patched.setattr(target, step.removeprefix("os."), stop)
        for _ in range(2):  # at the first use this stops while the marker is written
            with pytest.raises(HardStop):
                night.look()
            assert len(night.temporary()) <= 1
            night.restart()
    night.look(woken=True)
    assert night.reason() is None and not night.temporary() and len(night.files()) == 1
    for _ in range(2):
        with monkeypatch.context() as patched:
            patched.setattr(job_module, "check_backup", stop)
            with pytest.raises(HardStop):
                night.look(timedelta(days=1))
        assert len(night.temporary()) == 1
    night.restart()
    night.look(woken=True)
    assert not night.temporary() and len(night.files()) == 2


def test_lock_does_not_wait_for_a_hanging_share(
    night: Night, monkeypatch: pytest.MonkeyPatch
) -> None:
    hangs, release = threading.Event(), threading.Event()

    def hang(*args: Any) -> None:
        hangs.set()
        release.wait(20)

    during_the_backup(night, monkeypatch, lambda: hang())
    night.job.start()
    try:
        assert hangs.wait(10)
        started = time.monotonic()
        client = browser(night.app)
        csrf = sign_in(client)
        assert night.reason() is None
        night.now += timedelta(minutes=11)
        assert BACKUP_MESSAGES["folder_hangs"] in client.get("/settings").text
        assert client.post("/api/v1/auth/lock", headers=csrf).status_code == 200
        assert time.monotonic() - started < 5
        monkeypatch.setattr(job_module, "STOP_WAIT_SECONDS", 0.1)
        night.job.stop()
    finally:
        release.set()


# ---- the right folder -----------------------------------------------------------


@pytest.mark.parametrize("damage", ["missing", "different", "link", "folder"])
def test_folder_that_is_not_the_chosen_one(
    night: Night, hub_log: Lines, damage: str
) -> None:
    night.look()
    marker = night.marker()
    text = marker.read_text()
    marker.unlink()
    if damage == "different":
        marker.write_text(text.replace("Folder: ", "Folder: 0"))
    elif damage == "link":
        other = night.folder.parent / "marker.txt"
        other.write_text(text)
        marker.symlink_to(other)
    elif damage == "folder":
        marker.mkdir()
    before = sorted(os.listdir(night.folder))
    night.look(timedelta(days=1))
    assert night.reason() == "folder_different"
    assert sorted(os.listdir(night.folder)) == before
    assert "different folder or a disconnected network share" in logged_by(hub_log)

    client = browser(night.app)
    csrf = sign_in(client)
    refused = client.post("/api/v1/backup/now", headers=csrf, json={})
    assert refused.status_code == 400
    assert refused.json()["error"]["code"] == "CONFIRM_REQUIRED"
    assert refused.json()["error"]["details"] == {"reason": "folder_different"}
    assert sorted(os.listdir(night.folder)) == before
    if damage == "folder":
        marker.rmdir()  # the hub never deletes a folder
    confirmed = client.post("/api/v1/backup/now", headers=csrf, json={"confirm_folder": True})
    assert confirmed.status_code == 200, confirmed.text
    assert len(night.files()) == 2 and not marker.is_symlink()
    if damage == "link":
        assert other.read_text() == text
    night.look(timedelta(days=1))
    assert night.reason() is None and len(night.files()) == 3


def test_earlier_folder_is_not_taken_for_the_confirmed_one(night: Night) -> None:
    night.look()
    local = night.folder.rename(night.folder.parent / "local")
    night.folder.mkdir()
    night.job.back_up_now(confirm_folder=True)
    share = night.folder.rename(night.folder.parent / "share")
    local.rename(night.folder)  # the share is disconnected again
    night.look(timedelta(days=1))
    assert night.reason() == "folder_different" and len(night.files()) == 1
    night.folder.rename(local)
    share.rename(night.folder)
    night.look(timedelta(hours=1))
    assert night.reason() is None and len(night.files()) == 2


def test_disconnected_share_is_noticed_at_the_start(night: Night) -> None:
    night.look()
    night.folder.rename(night.folder.parent / "share")
    night.folder.mkdir()
    night.restart()
    night.look(timedelta(minutes=1), woken=True)  # nothing is due
    assert night.reason() == "folder_different"
    assert night.job.info()["folder_state"] == "problem"
    night.folder.rmdir()
    (night.folder.parent / "share").rename(night.folder)
    night.look(timedelta(hours=1))
    assert night.reason() is None and night.job.info()["folder_state"] == "ready"
    assert len(night.files()) == 1
    assert night.activity() == [("ok", None), ("warning", "folder_different")]
    night.marker().unlink()
    night.look(timedelta(minutes=1), woken=True)
    assert night.activity()[-2:] == [("warning", "folder_different")] * 2


@pytest.mark.skipif(os.geteuid() == 0, reason="root may read everything")
def test_marker_that_cannot_be_read(night: Night) -> None:
    night.look()
    night.marker().chmod(0)
    night.look(timedelta(days=1))
    assert night.reason() == "folder_no_access" and len(night.files()) == 1
    with pytest.raises(HubError):
        night.job.back_up_now(confirm_folder=True)
    assert len(night.files()) == 1


def test_two_hubs_can_share_a_folder(night: Night, tmp_path: Path) -> None:
    second = tmp_path / "second"
    second.mkdir()
    vault, _key = Vault.create(second / "vault.db", PASSWORD)
    app = create_app(vault=vault, config=AppConfig(vault.db_path, backup_dir=night.folder))
    other: BackupJob = app.state.hub.backups
    other.clock = lambda: night.now
    for _ in range(16):
        night.look(timedelta(days=1))
        other.look()
        assert night.reason() is None and other.info()["last_error"] is None
    assert len(night.files()) == 2 * KEEP_DAYS


@pytest.mark.parametrize(
    "place", ["data", "data/inside", ".", "keyfile", "keyfile/inside", "link", "link/inside"]
)
def test_backups_are_never_mixed_with_the_vault_or_its_key(
    night: Night, tmp_path: Path, place: str
) -> None:
    (tmp_path / "link").symlink_to(tmp_path / "data")
    folder = tmp_path / place
    folder.mkdir(exist_ok=True)
    before = sorted(tmp_path.rglob("*"))
    night.state.config.backup_dir = folder
    night.look()
    assert night.reason() == "folder_refused"
    with pytest.raises(HubError):
        night.job.back_up_now(confirm_folder=True)
    assert sorted(tmp_path.rglob("*")) == before


def test_key_file_is_never_written_to_the_backup_folder(night: Night, tmp_path: Path) -> None:
    client = browser(night.app)
    csrf = sign_in(client)
    (tmp_path / "link").symlink_to(night.folder)
    for path in (night.folder / "hub.key", night.folder / "x" / "hub.key",
                 tmp_path / "link" / "hub.key", tmp_path / "hub.key"):
        answer = client.patch(
            "/api/v1/settings",
            headers=csrf,
            json={"key_file_enabled": True, "key_file_path": str(path)},
        )
        assert answer.status_code == 400 and "separate from the backup folder" in answer.text
        assert not path.exists()
    assert night.hub.key_file.exists()
    answer = client.patch(
        "/api/v1/settings", headers=csrf,
        json={"key_file_enabled": True, "key_file_path": "/bad\0path/hub.key"},
    )
    assert answer.status_code == 400


def test_overlap_behind_two_mounts_is_seen(monkeypatch: pytest.MonkeyPatch) -> None:
    """In a container, /data and /backup can be two views of the same host folder."""
    mounts = (
        "1 0 0:50 / / rw - overlay overlay rw\n"
        "2 1 8:1 /volumes/data /data rw - ext4 /dev/sda1 rw\n"
        "3 1 8:1 {root} /backup rw - ext4 /dev/sda1 rw\n"
    )
    for root, device, same in (
        ("/volumes/data", "8:1", True), ("/volumes/data/tls", "8:1", True),
        ("/volumes", "8:1", True), ("/volumes/data2", "8:1", False),
        ("/my\\040backups", "8:1", False), ("/volumes/data", "8:2", False),
    ):
        text = mounts.format(root=root).replace("3 1 8:1", f"3 1 {device}")
        monkeypatch.setattr(Path, "read_text", lambda self, text=text, **kwargs: text)
        assert overlaps(Path("/backup"), Path("/data")) is same, (root, device)


# ---- what the owner sees --------------------------------------------------------


WARNING = 'id="backup-warning"'


def test_warning_on_every_signed_in_page_and_nowhere_else(night: Night) -> None:
    night.look()
    client = browser(night.app)
    sign_in(client)
    entry = f"/entries/{night.hub.entry.id}"
    pages = ["/entries", "/entries/new", entry, entry + "/edit", entry + "/duplicate", "/tokens",
             "/activity", "/import", "/retirement-requests", "/settings", "/help"]
    night.now = START + timedelta(hours=47)
    for page in pages:
        answer = client.get(page)
        assert answer.status_code == 200 and WARNING not in answer.text, page
    night.now = START + timedelta(hours=49)
    for page in pages:
        assert client.get(page).text.count(WARNING) == 1, page
    assert client.get("/api/v1/settings").json()["settings"]["automatic_backup"]["warning"]
    stranger = browser(night.app)
    for page in ("/sign-in", "/recover", "/help", "/healthz", "/api/v1/auth/status",
                 "/api/v1/bootstrap/status"):
        text = stranger.get(page).text
        assert WARNING not in text and str(night.folder) not in text, page
    assert stranger.get("/api/v1/settings").status_code == 401
    night.vault.lock()
    assert WARNING not in stranger.get("/sign-in").text
    night.vault.unlock(PASSWORD)
    night.look(woken=True)
    client = browser(night.app)
    sign_in(client)
    assert WARNING not in client.get("/entries").text


def test_warning_when_there_was_never_a_good_backup(
    night: Night, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(job_module, "_write", os_error(errno.ENOSPC))
    night.look()
    night.look(timedelta(hours=47))
    assert night.job.warning() == ""
    night.restart()
    night.look(timedelta(hours=2))
    assert "no good backup yet" in night.job.warning()


def test_everything_is_off_without_the_setting(
    hub: Hub, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GPH_BACKUP_DIR", "")
    app = hub.start()
    with TestClient(app, client=("127.0.0.1", 55000), follow_redirects=False) as client:
        assert app.state.hub.backups._thread is None
        csrf = sign_in(client)
        info = client.get("/api/v1/settings").json()["settings"]["automatic_backup"]
        assert info["enabled"] is False and info["warning"] is None
        page = client.get("/settings").text
        assert "GPH_BACKUP_HOST_DIR" in page and "/settings/backup-now" not in page
        answer = client.post("/api/v1/backup/now", headers=csrf, json={})
        assert (answer.status_code, answer.json()["error"]["code"]) == (409, "BACKUP_OFF")
    row = hub.vault()._require_unlocked().query_one(
        "SELECT count(*) AS n FROM meta WHERE key = 'automatic_backup'"
    )
    assert row["n"] == 0
    assert all(event.action != "automatic_backup" for event in hub.vault().list_activity())


def test_back_up_now_on_the_website(night: Night) -> None:
    client = quiet_browser(night.app)
    csrf = sign_in(client)["X-CSRF-Token"]
    page = client.get("/settings").text
    assert "Back up now" in page and "none yet" in page
    for data in ({}, {"csrf_token": "wrong"}):
        assert client.post("/settings/backup-now", data=data).status_code == 403
    assert client.post("/api/v1/backup/now", json={}).status_code == 403
    assert browser(night.app).post("/api/v1/backup/now", json={}).status_code == 401
    assert browser(night.app).post("/settings/backup-now").headers["location"] == "/sign-in"
    assert not night.files()

    saved = client.post("/settings/backup-now", data={"csrf_token": csrf})
    assert saved.headers["location"] == "/settings?notice=backup_saved#backup"
    assert len(night.files()) == 1
    page = client.get("/settings").text
    # An automatic backup is not a download.
    assert "No backup for download is recorded" in page and "none yet" not in page

    night.marker().unlink()
    night.now += timedelta(minutes=1)
    refused = client.post("/settings/backup-now", data={"csrf_token": csrf})
    text = html.unescape(refused.text)
    assert refused.status_code == 400 and 'name="confirm_folder"' in text
    assert text.count(BACKUP_MESSAGES["folder_different"]) == 2
    confirmed = client.post(
        "/settings/backup-now", data={"csrf_token": csrf, "confirm_folder": "1"}
    )
    assert confirmed.status_code == 303 and night.activity()[-1] == ("ok", None)
    assert 'name="confirm_folder"' not in client.get("/settings").text


def test_failed_back_up_now_says_why(night: Night, monkeypatch: pytest.MonkeyPatch) -> None:
    client = quiet_browser(night.app)
    csrf = sign_in(client)
    monkeypatch.setattr(job_module, "_write", os_error(errno.ENOSPC))
    answer = client.post("/api/v1/backup/now", headers=csrf, json={})
    assert answer.status_code == 500
    assert answer.json()["error"] == {
        "code": "BACKUP_NOT_SAVED",
        "message": BACKUP_MESSAGES["folder_full"],
        "details": {"reason": "folder_full"},
    }
    page = client.post("/settings/backup-now", data={"csrf_token": csrf["X-CSRF-Token"]})
    assert "The backup folder has no free space" in page.text and "synthetic" not in page.text


# ---- the running task -----------------------------------------------------------


def eventually(check: Callable[[], bool]) -> None:
    for _ in range(200):
        if check():
            return
        time.sleep(0.05)
    raise AssertionError("it did not happen within ten seconds")


def test_task_starts_with_the_app_and_wakes_up_after_a_sign_in(
    night: Night, monkeypatch: pytest.MonkeyPatch
) -> None:
    night.vault.lock()
    assert night.job._thread is None
    with TestClient(night.app, client=("127.0.0.1", 55000)) as client:
        time.sleep(0.2)
        assert not night.files()
        csrf = sign_in(client)
        eventually(lambda: len(night.files()) == 1 and night.job.info()["last_good_at"] is not None)
        night.now += timedelta(minutes=1)
        answer = client.post(
            "/api/v1/auth/change-password",
            headers=csrf,
            json={"old_password": PASSWORD, "new_password": NEW_PASSWORD},
        )
        assert answer.status_code == 200
        eventually(lambda: len(night.activity()) == 2)
        thread = night.job._thread
        assert thread is not None and thread.is_alive()
    assert not thread.is_alive()


LOGGED_IN_A_CONTAINER = """
import sys, time
import uvicorn
from fastapi.testclient import TestClient
from password_hub.app import create_full_app_from_env

uvicorn.Config(create_full_app_from_env, factory=True)  # sets up logging as at a real start
app = create_full_app_from_env()
vault = app.state.vault
with TestClient(app):
    vault.lock()
    app.state.hub.backups.wake()
    time.sleep(0.5)
    vault.unlock(sys.argv[1])
    time.sleep(2)
"""


def test_log_lines_of_a_real_start(night: Night, hub: Hub) -> None:
    source = Path(job_module.__file__).parent.parent
    for folder_gone in (False, True):
        if folder_gone:
            night.marker().unlink()
        result = subprocess.run(
            [sys.executable, "-W", "ignore", "-c", LOGGED_IN_A_CONTAINER, PASSWORD],
            capture_output=True, text=True, check=False, timeout=60,
            env={**os.environ, "PYTHONPATH": str(source)},
        )
        assert result.returncode == 0, result.stderr
        assert "Automatic backup is on." in result.stderr
        assert BACKUP_MESSAGES["locked"] in result.stderr
        assert (BACKUP_MESSAGES["folder_different"] in result.stderr) is folder_gone
        for value in (hub.key_hex, hub.recovery_key, PASSWORD, CANARY, str(night.folder)):
            assert value not in result.stderr
    assert len(night.files()) == 1


def while_it_hangs(
    night: Night, slow_post: tuple[str, dict[str, str]], hangs: threading.Event,
    release: threading.Event, *, signed_in: bool = True,
) -> None:
    """The whole hub has to answer, on one event loop, while one request hangs."""
    client = browser(night.app)
    csrf = {"csrf_token": sign_in(client)["X-CSRF-Token"]}
    if not signed_in:
        night.vault.lock()
    recover = {"recovery_key": night.hub.recovery_key, "new_password": NEW_PASSWORD}

    async def run() -> None:
        transport = httpx2.ASGITransport(
            app=night.app, client=("127.0.0.1", 55000), raise_app_exceptions=False
        )
        async with httpx2.AsyncClient(
            transport=transport, base_url="http://testserver", cookies=dict(client.cookies)
        ) as hub:
            slow = asyncio.create_task(hub.post(slow_post[0], data={**csrf, **slow_post[1]}))
            assert await asyncio.to_thread(hangs.wait, 10)
            lock = None
            if signed_in:
                assert (await hub.get("/entries")).status_code == 200
                lock = asyncio.create_task(hub.post("/lock", data=csrf))
            else:  # the slow request is a sign-in, and that does not wait for the folder
                answer = await asyncio.wait_for(asyncio.shield(slow), 2)
                assert answer.headers["location"] == "/entries"
            recovery = asyncio.create_task(hub.post("/recover", data=recover))
            for _ in range(3):
                assert (await hub.get("/healthz")).status_code == 200
            if lock is not None:
                assert (await lock).headers["location"] == "/sign-in" and night.vault.locked
            assert 'id="recovery-key-value"' in (await recovery).text
            if signed_in:
                assert not slow.done(), "the hub stood still until the hanging request ended"
            release.set()
            await slow

    asyncio.run(run())


@pytest.mark.parametrize(
    "what", ["settings", "back up now", "key file while it is saved", "sign-in"]
)
def test_one_hanging_request_never_stops_the_hub(
    night: Night, monkeypatch: pytest.MonkeyPatch, what: str
) -> None:
    hangs, release = threading.Event(), threading.Event()

    def hang(*args: Any) -> None:
        hangs.set()
        assert release.wait(5), "nobody could release it"

    save = {"server_instructions": "Synthetic", "link_lifetime_seconds": "60",
            "key_file_submitted": "1", "key_file_enabled": "1"}
    if what == "settings":
        resolve = os.path.realpath

        def realpath(path: Any, **kwargs: Any) -> Any:
            if Path(path) == night.folder:
                hang()
            return resolve(path, **kwargs)

        monkeypatch.setattr(os.path, "realpath", realpath)
        while_it_hangs(night, ("/settings", save), hangs, release)
    elif what == "back up now":
        during_the_backup(night, monkeypatch, hang)
        while_it_hangs(night, ("/settings/backup-now", {}), hangs, release)
    elif what == "key file while it is saved":
        monkeypatch.setattr(vault_module, "write_key_file", hang)
        while_it_hangs(night, ("/settings", save), hangs, release)
    else:
        real = vault_module._delete_unfinished_writes
        arranged: list[Path] = []

        def delete(folder: Path, db_key: bytes) -> None:
            if arranged:
                hang()
            arranged.append(folder)  # the first sign-in only prepares this test
            real(folder, db_key)

        night.vault.lock()
        monkeypatch.setattr(vault_module, "_delete_unfinished_writes", delete)
        while_it_hangs(
            night, ("/sign-in", {"password": PASSWORD}), hangs, release, signed_in=False
        )


def test_no_ordinary_page_looks_at_the_key_file_folder(
    night: Night, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = browser(night.app)
    sign_in(client)
    monkeypatch.setattr("password_hub.owner_api.is_startup_path", os_error(errno.EIO))
    page = client.get("/entries")
    assert page.status_code == 200 and "a restart opens the vault again" in page.text


def test_confirmed_new_folder_starts_without_a_good_backup(
    night: Night, monkeypatch: pytest.MonkeyPatch
) -> None:
    night.look()
    night.look(timedelta(days=1))  # so the last good backup is newer than the first start
    night.folder.rename(night.folder.parent / "old")
    night.folder.mkdir()
    night.now += timedelta(hours=30)
    with monkeypatch.context() as patched:
        patched.setattr(night.vault, "make_backup", os_error(errno.ENOSPC))
        with pytest.raises(HubError):
            night.job.back_up_now(confirm_folder=True)
        assert len(list(night.folder.iterdir())) == 1, "only the marker"
        assert night.job.info()["last_good_at"] is None and night.job.warning() == ""
        night.look(timedelta(hours=1))
        assert night.reason() == "folder_full"
        # The owner is without a new backup since the last one in the old folder.
        night.look(timedelta(hours=18))
        assert "has no good backup yet" in night.job.warning()
    night.look(timedelta(hours=1))
    assert night.reason() is None and len(night.files()) == 1 and night.job.warning() == ""


def test_huge_file_in_place_of_the_marker(night: Night) -> None:
    night.look()
    os.truncate(night.marker(), 1 << 42)  # takes no space, but does not fit in memory
    night.look(timedelta(days=1))
    assert night.reason() == "folder_different"
    night.job.back_up_now(confirm_folder=True)
    assert night.marker().stat().st_size < 1000


@pytest.mark.parametrize("error", [OSError(errno.EACCES, "synthetic"), RuntimeError("synthetic")])
def test_look_never_raises(
    night: Night, monkeypatch: pytest.MonkeyPatch, hub_log: Lines, error: Exception
) -> None:
    def broken(self: Vault) -> bool:
        raise error

    night.vault.lock()
    with monkeypatch.context() as patched:
        patched.setattr(Vault, "first_run", property(broken))
        night.look(woken=True)
    assert "synthetic" not in logged_by(hub_log)
    night.vault.unlock(PASSWORD)
    night.look(woken=True)
    assert night.reason() is None and len(night.files()) == 1


def test_ended_task_is_never_shown_as_healthy(
    night: Night, monkeypatch: pytest.MonkeyPatch
) -> None:
    night.look()
    monkeypatch.setattr(threading, "excepthook", lambda args: None)

    def stop(**kwargs: Any) -> None:
        raise HardStop

    monkeypatch.setattr(night.job, "look", stop)
    night.job.start()
    assert night.job._thread is not None
    night.job._thread.join(10)
    info = night.job.info()
    assert info["last_error"]["reason"] == "stopped" and info["next_due_at"] is None
    assert info["folder_state"] == "problem"
    client = browser(night.app)
    sign_in(client)
    assert BACKUP_MESSAGES["stopped"] in client.get("/settings").text


@pytest.mark.parametrize("restarted", [False, True])
def test_failed_back_up_now_is_tried_again_until_one_is_good(
    night: Night, monkeypatch: pytest.MonkeyPatch, restarted: bool
) -> None:
    night.look()
    with monkeypatch.context() as patched:
        patched.setattr(job_module, "_write", os_error(errno.ENOSPC))
        with pytest.raises(HubError):
            night.job.back_up_now()
        for _ in range(3):
            night.look(timedelta(hours=1))
            assert night.reason() == "folder_full"
    if restarted:
        night.restart()
    night.look(timedelta(hours=1), woken=restarted)
    assert night.reason() is None
    assert night.job.info()["last_good_at"] == night.now.isoformat()
    last = night.files()
    night.look(timedelta(hours=1))
    assert night.files() == last, "it goes on although the last one was good"


def test_vault_error_of_back_up_now_is_tried_again(night: Night) -> None:
    night.look()
    conn = night.vault._require_unlocked().conn
    conn.execute(
        "CREATE TRIGGER synthetic_block BEFORE UPDATE ON meta "
        "BEGIN SELECT RAISE(ABORT, 'synthetic'); END"
    )
    with pytest.raises(HubError):
        night.job.back_up_now()
    conn.execute("DROP TRIGGER synthetic_block")
    night.look(timedelta(hours=1))
    assert night.job.info()["last_good_at"] == night.now.isoformat()


def test_sign_in_after_a_failure_tries_again_at_once(
    night: Night, monkeypatch: pytest.MonkeyPatch
) -> None:
    with monkeypatch.context() as patched:
        patched.setattr(job_module, "_write", os_error(errno.ENOSPC))
        night.look()
    night.look(timedelta(minutes=1))
    assert night.reason() == "folder_full", "it did not wait for the hour"
    night.vault.lock()
    sign_in(browser(night.app))
    woken = night.job._wake.is_set()
    night.look(woken=woken)
    assert night.reason() is None and len(night.files()) == 1


def test_many_clicks_cost_only_the_older_files_of_that_day(night: Night) -> None:
    for _ in range(KEEP_DAYS):
        night.look(timedelta(days=1))
    nights = night.files()
    for _ in range(KEEP_DAYS + 1):
        night.now += timedelta(minutes=1)
        night.job.back_up_now()
    assert night.files()[:-1] == nights[:-1] and len(night.files()) == KEEP_DAYS
    assert night.files()[-1] == file_name(night.marker().name.split("-")[2], night.now)


def test_nothing_is_deleted_before_the_new_backup_is_recorded(
    night: Night, monkeypatch: pytest.MonkeyPatch
) -> None:
    night.look()
    write = job_module._write

    def then_lock(*args: Any) -> bool:
        saved = write(*args)
        night.vault.lock()
        return saved

    monkeypatch.setattr(job_module, "_write", then_lock)
    night.now += timedelta(hours=1)
    with pytest.raises(HubError):
        night.job.back_up_now()
    assert len(night.files()) == 2


@pytest.mark.parametrize("name", ["key_file_path", "key_file_other_path"])
def test_saved_key_file_path_counts_also_if_it_is_not_the_startup_path(
    night: Night, name: str
) -> None:
    db = night.vault._require_unlocked()
    db.execute(
        "INSERT INTO meta (key, value) VALUES (?, ?) "
        "ON CONFLICT (key) DO UPDATE SET value = excluded.value",
        (name, str(night.folder / "hub.key")),
    )
    night.look()
    assert night.reason() == "folder_refused" and not list(night.folder.iterdir())


# ---- deployment -----------------------------------------------------------------


def test_compose_mounts_the_chosen_folder_or_an_unused_volume(tmp_path: Path) -> None:
    settings = tmp_path / "hub.env"
    for line in ("", "GPH_BACKUP_HOST_DIR=\n"):
        settings.write_text(line)
        config = _compose_config(settings)
        hub = config["services"]["hub"]
        assert hub["environment"]["GPH_BACKUP_HOST_DIR"] == ""
        assert [(v["type"], v["source"], v["target"]) for v in hub["volumes"]] == [
            ("volume", "gph-data", "/data"), ("volume", "gph-keyfile", "/keyfile"),
            ("volume", "gph-backup", "/backup"),
        ]
        assert set(config["volumes"]) == {"gph-data", "gph-keyfile", "gph-backup"}
    for folder in ("/srv/aph backups", "//nas.example.test/share/aph", "C:/Users/owner/My APH",
                   "\\\\nas.example.test\\share\\aph", "C:\\Users\\owner\\My APH"):
        settings.write_text(f"GPH_BACKUP_HOST_DIR={folder}\n")
        hub = _compose_config(settings)["services"]["hub"]
        assert hub["environment"]["GPH_BACKUP_HOST_DIR"] == folder
        assert [(v["type"], v["source"], v["target"]) for v in hub["volumes"]] == [
            ("volume", "gph-data", "/data"), ("volume", "gph-keyfile", "/keyfile"),
            ("bind", folder, "/backup"),
        ]
        assert hub["read_only"] is True and hub["cap_drop"] == ["ALL"]
    settings.write_text("GPH_BACKUP_HOST_DIR=backups\n")
    with pytest.raises(AssertionError, match="undefined volume backups"):
        _compose_config(settings)


@pytest.mark.parametrize("insecure", ["0", "1"])
@pytest.mark.parametrize("host_dir", [None, "", "/srv/aph backups", "C:\\Users\\owner\\APH"])
def test_entrypoint_turns_it_on_only_for_a_chosen_folder(
    tmp_path: Path, host_dir: str | None, insecure: str
) -> None:
    # Stands in for Python: answers the TLS step, then shows what the hub would get.
    python = tmp_path / "python"
    python.write_text(
        '#!/bin/sh\nif [ "$1" = "-" ]; then cat >/dev/null; echo cert; echo key; exit 0; fi\n'
        'echo "STARTED with [$GPH_BACKUP_DIR]"\n'
    )
    python.chmod(0o755)
    env = {"PATH": os.environ["PATH"], "GPH_PYTHON": str(python), "GPH_INSECURE_MCP": insecure,
           "GPH_DB_PATH": str(tmp_path / "data" / "vault.db")}
    if host_dir is not None:
        env["GPH_BACKUP_HOST_DIR"] = host_dir
    result = subprocess.run(
        ["bash", str(automatic.ROOT / "packaging" / "entrypoint.sh")],
        capture_output=True, text=True, check=False, env=env,
    )
    assert result.returncode == 0, result.stderr
    assert f"STARTED with [{'/backup' if host_dir else ''}]" in result.stdout


def test_meta_row_survives_as_plain_json(night: Night) -> None:
    night.look()
    row = night.vault._require_unlocked().query_one(
        "SELECT value FROM meta WHERE key = 'automatic_backup'"
    )
    assert set(json.loads(row["value"])) == {
        "hub_id", "on_since", "folder_id", "last_good", "keys", "owner_only", "failure",
        "unfinished",
    }


def test_busy_vault_is_a_reason_and_not_a_crash(
    night: Night, hub: Hub, monkeypatch: pytest.MonkeyPatch
) -> None:
    night.look()
    other = hub.vault()._require_unlocked().conn
    monkeypatch.setattr("password_hub.db.BUSY_SECONDS", 0)
    other.execute("BEGIN IMMEDIATE")
    night.look(timedelta(days=1))
    assert night.reason() == "vault_busy" and len(night.files()) == 1
    other.rollback()
    night.look(timedelta(hours=1))
    assert night.reason() is None and len(night.files()) == 2
